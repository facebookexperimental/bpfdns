/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */

#include <gtest/gtest.h>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <sstream>

#define main dns_loader_main_for_test
#include "bpfdns/dns_loader.cpp" // @manual
#undef main

using namespace std::chrono_literals;

namespace {
constexpr int kConfigFd = 43;
constexpr int kLinkFd = 44;
constexpr int kRrsetsFd = 45;
constexpr int kRedirectFd = 46;

struct LinkUpdate {
  int link_fd;
  int prog_fd;
  uint32_t flags;
  uint32_t old_prog_id;
};

// NOLINTBEGIN(facebook-avoid-non-const-global-variables)
std::map<DnsKey, dns_record> entries;
std::map<std::pair<DnsKey, uint16_t>, dns_rrset> rrsets;
dns_config config{};
dns_redirect_config redirect_config{};
// The number of entries when config was last written
size_t entries_at_config_write = 0;
int update_error = 0;
int iterate_error = 0;
int delete_error = 0;
__u32 map_capacity = std::numeric_limits<__u32>::max();
__u32 rrsets_capacity = std::numeric_limits<__u32>::max();
bpf_link_info link_info{};
int prog_get_error = 0;
int link_update_error = 0;
// The programs of the fds that bpf_prog_get_fd_by_id returned
std::map<int, uint32_t> prog_ids;
std::vector<LinkUpdate> link_updates;
// Regular files stand in for pins. bpf_obj_get opens them, and the info of an
// fd it returned is the map or link info under the file's path.
std::map<int, std::string> pin_fds;
std::vector<std::string> opened_pins;
std::map<std::string, bpf_map_info> pinned_maps;
std::map<std::string, bpf_link_info> pinned_links;
// The last value written to each pinned map
std::map<std::string, std::vector<uint8_t>> pinned_values;
// NOLINTEND(facebook-avoid-non-const-global-variables)

DnsKey keyOf(const void* key) {
  DnsKey result{};
  memcpy(result.data(), key, result.size());
  return result;
}

std::pair<DnsKey, uint16_t> rrsetKeyOf(const void* key) {
  const auto* rrset_key = static_cast<const dns_rrset_key*>(key);
  return {keyOf(rrset_key->name), rrset_key->type};
}

// A name in wire format
DnsKey nameKey(const std::string& name) {
  DnsKey key{};
  size_t off = 0;
  std::istringstream labels(name);
  for (std::string label; std::getline(labels, label, '.');) {
    key[off++] = static_cast<uint8_t>(label.size());
    std::copy(label.begin(), label.end(), key.begin() + off);
    off += label.size();
  }
  return key;
}

// A name in wire format, without the padding of a key
std::vector<uint8_t> wireName(const std::string& name) {
  const auto key = nameKey(name);
  return {key.begin(), key.begin() + name.size() + 2};
}

// keep.test with one address of the type more than a name holds
std::string tooManyAddresses(
    const std::string& type,
    const std::string& prefix) {
  std::string json = R"({"keep.test":{")" + type + R"(":[)";
  for (int i = 1; i <= MAX_RECORDS + 1; i++) {
    json += (i > 1 ? ",\"" : "\"") + prefix + std::to_string(i) + "\"";
  }
  return json + "]}}";
}

// _x._tcp.keep.test with an SRV record to each target
std::string srvNames(const std::vector<std::string>& targets) {
  std::string records;
  for (const auto& target : targets) {
    records += fmt::format(
        R"({}{{"priority":0,"weight":0,"port":1,"target":"{}"}})",
        records.empty() ? "" : ",",
        target);
  }
  return R"({"_x._tcp.keep.test":{"SRV":[)" + records + "]}}";
}
} // namespace

extern "C" int __wrap_bpf_map_update_elem(
    int fd,
    const void* key,
    const void* value,
    __u64 flags) {
  EXPECT_EQ(flags, BPF_ANY);
  if (update_error) {
    errno = update_error;
    return -1;
  }
  if (pin_fds.count(fd)) {
    const auto& path = pin_fds[fd];
    const auto* bytes = static_cast<const uint8_t*>(value);
    pinned_values[path].assign(bytes, bytes + pinned_maps[path].value_size);
    return 0;
  }
  if (fd == kConfigFd) {
    config = *static_cast<const dns_config*>(value);
    entries_at_config_write = entries.size();
    return 0;
  }
  if (fd == kRedirectFd) {
    redirect_config = *static_cast<const dns_redirect_config*>(value);
    return 0;
  }
  if (fd == kRrsetsFd) {
    if (!rrsets.count(rrsetKeyOf(key)) && rrsets.size() >= rrsets_capacity) {
      errno = E2BIG;
      return -1;
    }
    rrsets[rrsetKeyOf(key)] = *static_cast<const dns_rrset*>(value);
    return 0;
  }
  EXPECT_EQ(fd, 42);
  if (!entries.count(keyOf(key)) && entries.size() >= map_capacity) {
    errno = E2BIG;
    return -1;
  }
  entries[keyOf(key)] = *static_cast<const dns_record*>(value);
  return 0;
}

extern "C" int
__wrap_bpf_map_lookup_elem(int fd, const void* /* key */, void* value) {
  if (fd == kRedirectFd) {
    memcpy(value, &redirect_config, sizeof(redirect_config));
    return 0;
  }
  EXPECT_EQ(fd, kConfigFd);
  memcpy(value, &config, sizeof(config));
  return 0;
}

extern "C" int
__wrap_bpf_map_get_next_key(int fd, const void* key, void* next) {
  if (fd == kRrsetsFd) {
    auto it = key ? rrsets.upper_bound(rrsetKeyOf(key)) : rrsets.begin();
    if (it == rrsets.end()) {
      errno = ENOENT;
      return -1;
    }
    dns_rrset_key next_key{};
    std::copy(it->first.first.begin(), it->first.first.end(), next_key.name);
    next_key.type = it->first.second;
    memcpy(next, &next_key, sizeof(next_key));
    return 0;
  }
  EXPECT_EQ(fd, 42);
  if (iterate_error) {
    errno = iterate_error;
    return -1;
  }
  auto it = key ? entries.find(keyOf(key)) : entries.end();
  it = it == entries.end() ? entries.begin() : std::next(it);
  if (it == entries.end()) {
    errno = ENOENT;
    return -1;
  }
  memcpy(next, it->first.data(), it->first.size());
  return 0;
}

extern "C" int __wrap_bpf_map_delete_elem(int fd, const void* key) {
  if (fd == kRrsetsFd) {
    return rrsets.erase(rrsetKeyOf(key)) ? 0 : (errno = ENOENT, -1);
  }
  EXPECT_EQ(fd, 42);
  if (delete_error) {
    errno = delete_error;
    return -1;
  }
  if (!entries.erase(keyOf(key))) {
    errno = ENOENT;
    return -1;
  }
  return 0;
}

extern "C" int
__wrap_bpf_obj_get_info_by_fd(int fd, void* info, __u32* info_len) {
  const auto pin = pin_fds.find(fd);
  if (pin != pin_fds.end() && pinned_links.count(pin->second)) {
    memcpy(info, &pinned_links[pin->second], sizeof(bpf_link_info));
    return 0;
  }
  if (fd == kLinkFd) {
    memcpy(info, &link_info, sizeof(link_info));
    return 0;
  }
  EXPECT_EQ(*info_len, sizeof(bpf_map_info));
  if (pin != pin_fds.end()) {
    memcpy(info, &pinned_maps[pin->second], sizeof(bpf_map_info));
    return 0;
  }
  if (fd == kRrsetsFd) {
    static_cast<bpf_map_info*>(info)->max_entries = rrsets_capacity;
    return 0;
  }
  EXPECT_EQ(fd, 42);
  static_cast<bpf_map_info*>(info)->max_entries = map_capacity;
  return 0;
}

extern "C" int __wrap_bpf_prog_get_fd_by_id(__u32 id) {
  if (prog_get_error) {
    errno = prog_get_error;
    return -1;
  }
  // A real fd, which move_link closes
  const int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
  prog_ids[fd] = id;
  return fd;
}

extern "C" int __wrap_bpf_link_update(
    int link_fd,
    int new_prog_fd,
    const struct bpf_link_update_opts* opts) {
  link_updates.push_back(
      {link_fd,
       new_prog_fd,
       opts->flags,
       prog_ids[static_cast<int>(opts->old_prog_fd)]});
  if (link_update_error) {
    errno = link_update_error;
    return -1;
  }
  return 0;
}

extern "C" int __wrap_bpf_obj_get(const char* path) {
  opened_pins.emplace_back(path);
  const int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    pin_fds[fd] = path;
  }
  return fd;
}

class DnsLoaderTest : public ::testing::Test {
 protected:
  void SetUp() override {
    char path[] = "/tmp/dns-loader-test-XXXXXX";
    const int fd = mkstemp(path);
    ASSERT_GE(fd, 0);
    close(fd);
    old_path_ = FLAGS_json_file_path;
    FLAGS_json_file_path = path;
    entries.clear();
    rrsets.clear();
    config = {};
    map_capacity = rrsets_capacity = std::numeric_limits<__u32>::max();
    update_error = iterate_error = delete_error = 0;
  }
  void TearDown() override {
    unlink(FLAGS_json_file_path.c_str());
    FLAGS_json_file_path = old_path_;
  }
  std::optional<std::string> load(const std::string& json) {
    std::ofstream(FLAGS_json_file_path) << json;
    return load_map_from_json(42, kConfigFd);
  }
  std::optional<std::string> loadWithRrsets(const std::string& json) {
    std::ofstream(FLAGS_json_file_path) << json;
    return load_map_from_json(42, kConfigFd, kRrsetsFd);
  }
  std::string old_path_;
};

TEST_F(DnsLoaderTest, Reload_RemovedHostnames_DeletesOnlyStaleEntries) {
  ASSERT_FALSE(load(R"({"old.test":{"A":["192.0.2.1"]},"keep.test":{}})"));
  ASSERT_FALSE(load(R"({"keep.test":{},"new.test":{"AAAA":["2001:db8::1"]}})"));
  DnsKey keep{'\4', 'k', 'e', 'e', 'p', '\4', 't', 'e', 's', 't'};
  DnsKey added{'\3', 'n', 'e', 'w', '\4', 't', 'e', 's', 't'};
  std::set<DnsKey> actual;
  for (const auto& [key, record] : entries) {
    actual.insert(key);
  }
  EXPECT_EQ(actual, (std::set<DnsKey>{keep, added}));
  EXPECT_EQ(entries.at(keep).a_count, 0);
  EXPECT_EQ(entries.at(added).aaaa_count, 1);
  ASSERT_FALSE(load("{}"));
  EXPECT_TRUE(entries.empty());
}

TEST_F(DnsLoaderTest, Load_InvalidConfig_PreservesExistingEntries) {
  ASSERT_FALSE(load(R"({"keep.test":{"A":["192.0.2.1"]}})"));
  const auto original = entries.begin()->second;
  for (const auto& invalid : std::vector<std::string>{
           "not json",
           "[]",
           R"({"keep.test":false})",
           "{\"" + std::string(64, 'a') + "\":{}}",
           R"({"keep.test":{"A":["192.0.2.300"]}})",
           R"({"keep.test":{"AAAA":[false]}})",
           R"({"keep.test":{"A":false}})",
           R"({"keep.test":{"a":["192.0.2.2"]}})",
           R"({"keep.test":{"A":["192.0.2.1","192.0.2.2","bad"]}})",
           tooManyAddresses("A", "192.0.2."),
           tooManyAddresses("AAAA", "2001:db8::"),
           R"({"":{}})",
           R"({".":{}})",
           R"({"keep..test":{}})",
           R"({"keep.test..":{}})",
           R"({"keep.test":{},"keep.test.":{}})",
           R"({"keep.test":{},"KEEP.test":{}})",
           R"({"aaa.test":{},"keep.test":{"AAAA":["bad"]}})"}) {
    SCOPED_TRACE(invalid);
    EXPECT_TRUE(load(invalid));
    ASSERT_EQ(entries.size(), 1);
    EXPECT_EQ(memcmp(&entries.begin()->second, &original, sizeof(original)), 0);
  }
}

TEST_F(DnsLoaderTest, Load_MixedCaseName_StoredInLowercase) {
  ASSERT_FALSE(load(R"({"Keep.TEST":{}})"));
  const DnsKey keep{'\4', 'k', 'e', 'e', 'p', '\4', 't', 'e', 's', 't'};
  EXPECT_EQ(entries.size(), 1);
  EXPECT_TRUE(entries.count(keep));
}

TEST_F(DnsLoaderTest, Load_Zone_WrittenInLowercaseAfterNames) {
  config.expires_ns = 5;
  config.filter_servers = 1;
  ASSERT_FALSE(
      load(R"({"Zone.TEST":{"zone":true},"a.zone.test":{},"b.zone.test":{}})"));
  const std::vector<uint8_t> zone{
      '\4', 'z', 'o', 'n', 'e', '\4', 't', 'e', 's', 't', '\0'};
  ASSERT_EQ(config.zone_len, zone.size());
  EXPECT_TRUE(std::equal(zone.begin(), zone.end(), config.zone));
  EXPECT_EQ(entries_at_config_write, 3);
  EXPECT_EQ(config.expires_ns, 5);
  EXPECT_EQ(config.filter_servers, 1);

  ASSERT_FALSE(load(R"({"zone.test":{"zone":false}})"));
  EXPECT_EQ(config.zone_len, 0);
  EXPECT_EQ(config.zone[0], 0);
}

TEST_F(DnsLoaderTest, Load_ZoneWithTrailingDot_WrittenWithoutIt) {
  ASSERT_FALSE(load(R"({"zone.test.":{"zone":true}})"));
  const auto zone = wireName("zone.test");
  ASSERT_EQ(config.zone_len, zone.size());
  EXPECT_TRUE(std::equal(zone.begin(), zone.end(), config.zone));
}

TEST_F(DnsLoaderTest, Load_Failure_KeepsZone) {
  ASSERT_FALSE(load(R"({"zone.test":{"zone":true}})"));
  const auto zone_len = config.zone_len;
  for (const auto& invalid : std::vector<std::string>{
           R"({"zone.test":{"zone":1}})",
           R"({"zone.test":{"zone":true},"other.test":{"zone":true}})"}) {
    SCOPED_TRACE(invalid);
    EXPECT_TRUE(load(invalid));
    EXPECT_EQ(config.zone_len, zone_len);
  }
  update_error = ENOSPC;
  EXPECT_TRUE(load(R"({"other.test":{"zone":true}})"));
  EXPECT_EQ(config.zone_len, zone_len);
}

TEST_F(DnsLoaderTest, Reload_Failure_ClearsZoneUntilAFileLoads) {
  gflags::FlagSaver saver;
  FLAGS_reload_names = true;
  std::optional<std::filesystem::file_time_type> json_mtime;
  std::optional<std::filesystem::file_time_type> failed_json_mtime;
  const auto start = std::filesystem::file_time_type::clock::now();
  int files = 0;
  const auto reload = [&](const std::string& json) {
    std::ofstream(FLAGS_json_file_path) << json;
    std::filesystem::last_write_time(
        FLAGS_json_file_path, start + std::chrono::seconds(++files));
    reload_map_if_changed(42, kConfigFd, json_mtime, failed_json_mtime);
  };
  const auto zone = wireName("zone.test");
  config.expires_ns = 5;
  config.filter_servers = 1;
  reload(R"({"zone.test":{"zone":true},"old.zone.test":{}})");
  ASSERT_EQ(config.zone_len, zone.size());
  reload(R"({"zone.test":{"zone":true},"new.zone.test":{"A":["bad"]}})");
  EXPECT_EQ(config.zone_len, 0);
  EXPECT_EQ(config.expires_ns, 5);
  EXPECT_EQ(config.filter_servers, 1);
  EXPECT_EQ(entries.size(), 2);
  EXPECT_TRUE(entries.count(nameKey("old.zone.test")));
  reload(R"({"zone.test":{"zone":true},"new.zone.test":{}})");
  ASSERT_EQ(config.zone_len, zone.size());
  EXPECT_TRUE(std::equal(zone.begin(), zone.end(), config.zone));
}

TEST_F(DnsLoaderTest, Load_DeeplyNestedValue_ReturnsError) {
  const std::string nested =
      std::string(100000, '[') + std::string(100000, ']');
  EXPECT_TRUE(load(R"({"keep.test":{"A":[)" + nested + "]}}"));
  EXPECT_TRUE(load(R"({"keep.test":{"ttl":)" + nested + "}}"));
}

TEST_F(DnsLoaderTest, Load_UpdateFailure_DoesNotPruneExistingEntries) {
  ASSERT_FALSE(load(R"({"keep.test":{}})"));
  update_error = ENOSPC;
  const auto error = load(R"({"new.test":{}})");
  ASSERT_TRUE(error);
  EXPECT_NE(error->find("new.test"), std::string::npos);
  EXPECT_NE(
      error->find(std::generic_category().message(ENOSPC)), std::string::npos);
  EXPECT_EQ(entries.size(), 1);
}

TEST_F(DnsLoaderTest, Reload_IterationFailure_DoesNotDeleteEntries) {
  ASSERT_FALSE(load(R"({"keep.test":{}})"));
  iterate_error = EIO;
  EXPECT_TRUE(load("{}"));
  EXPECT_EQ(entries.size(), 1);
}

TEST_F(DnsLoaderTest, Reload_DeleteFailure_ReturnsError) {
  ASSERT_FALSE(load(R"({"keep.test":{}})"));
  delete_error = EACCES;
  EXPECT_TRUE(load("{}"));
  EXPECT_EQ(entries.size(), 1);
}

TEST_F(DnsLoaderTest, ParseRecords_TwoAddressesPerFamily_StoresBoth) {
  ASSERT_FALSE(load(
      R"({"host.test":{"A":["192.0.2.1","192.0.2.2"],"AAAA":["2001:db8::1","2001:db8::2"]}})"));
  dns_record expected{};
  expected.ttl = 3600;
  expected.a_count = expected.aaaa_count = 2;
  inet_pton(AF_INET, "192.0.2.1", &expected.a_records[0]);
  inet_pton(AF_INET, "192.0.2.2", &expected.a_records[1]);
  inet_pton(AF_INET6, "2001:db8::1", expected.aaaa_records[0]);
  inet_pton(AF_INET6, "2001:db8::2", expected.aaaa_records[1]);
  ASSERT_EQ(entries.size(), 1);
  EXPECT_EQ(memcmp(&entries.begin()->second, &expected, sizeof(expected)), 0);
}

TEST_F(DnsLoaderTest, Reload_FullMap_ReplacesStaleKeysAndKeepsDesiredEntries) {
  map_capacity = 2;
  ASSERT_FALSE(load(R"({"old.test":{},"keep.test":{"A":["192.0.2.1"]}})"));
  ASSERT_FALSE(load(
      R"({"new.test":{"AAAA":["2001:db8::1"]},"keep.test":{"A":["192.0.2.2"]}})"));
  const DnsKey keep{'\4', 'k', 'e', 'e', 'p', '\4', 't', 'e', 's', 't'};
  const DnsKey added{'\3', 'n', 'e', 'w', '\4', 't', 'e', 's', 't'};
  ASSERT_EQ(entries.size(), 2);
  ASSERT_TRUE(entries.count(keep));
  ASSERT_TRUE(entries.count(added));
  in_addr expected{};
  inet_pton(AF_INET, "192.0.2.2", &expected);
  EXPECT_EQ(entries.at(keep).a_records[0], expected.s_addr);
  EXPECT_EQ(entries.at(added).aaaa_count, 1);
}

TEST_F(DnsLoaderTest, Reload_NoStaleCapacity_ReturnsHostnameError) {
  map_capacity = 1;
  ASSERT_FALSE(load(R"({"keep.test":{}})"));
  const auto error = load(R"({"keep.test":{},"new.test":{}})");
  ASSERT_TRUE(error);
  EXPECT_NE(error->find("new.test"), std::string::npos);
  EXPECT_EQ(entries.size(), 1);
}

TEST_F(DnsLoaderTest, Reload_FullMapDeletionFailure_PreservesExistingEntry) {
  map_capacity = 1;
  ASSERT_FALSE(load(R"({"old.test":{}})"));
  delete_error = EACCES;
  EXPECT_TRUE(load(R"({"new.test":{}})"));
  EXPECT_EQ(entries.size(), 1);
}

TEST_F(DnsLoaderTest, ReloadNames_MoreNamesThanCapacity_KeepsCurrentNames) {
  gflags::FlagSaver flag_saver;
  FLAGS_reload_names = true;
  map_capacity = 2;
  ASSERT_FALSE(load(R"({"old.test":{},"keep.test":{}})"));
  const auto error = load(R"({"keep.test":{},"new.test":{},"more.test":{}})");
  ASSERT_TRUE(error);
  EXPECT_NE(error->find("Too many DNS names"), std::string::npos);
  const DnsKey old{'\3', 'o', 'l', 'd', '\4', 't', 'e', 's', 't'};
  EXPECT_EQ(entries.size(), 2);
  EXPECT_TRUE(entries.count(old));
  EXPECT_FALSE(load(R"({"keep.test":{},"new.test":{}})"));
}

TEST_F(DnsLoaderTest, ExtendAnswers_FreshHeartbeatAndLoadedNames_True) {
  const auto now = std::filesystem::file_time_type::clock::now();
  const auto just_loaded = now - 2s;
  const auto unchanged_for_an_hour = now - 1h;
  EXPECT_TRUE(
      should_extend_answers(30s, now, now - 10s, just_loaded, just_loaded));
  EXPECT_TRUE(should_extend_answers(
      30s, now, now - 10s, unchanged_for_an_hour, unchanged_for_an_hour));
}

TEST_F(DnsLoaderTest, ExtendAnswers_StaleOrMissingHeartbeat_False) {
  const auto now = std::filesystem::file_time_type::clock::now();
  const auto loaded = now - 1h;
  EXPECT_FALSE(should_extend_answers(30s, now, now - 31s, loaded, loaded));
  EXPECT_FALSE(should_extend_answers(30s, now, now + 31s, loaded, loaded));
  EXPECT_FALSE(should_extend_answers(30s, now, std::nullopt, loaded, loaded));
}

TEST_F(DnsLoaderTest, ExtendAnswers_NamesNotLoaded_False) {
  const auto now = std::filesystem::file_time_type::clock::now();
  const auto loaded = now - 1h;
  const auto changed = now - 1s;
  EXPECT_FALSE(should_extend_answers(30s, now, now, std::nullopt, changed));
  EXPECT_FALSE(should_extend_answers(30s, now, now, loaded, changed));
  EXPECT_FALSE(should_extend_answers(30s, now, now, loaded, std::nullopt));
}

TEST_F(DnsLoaderTest, ExtendAnswers_KeepsFilterServers) {
  gflags::FlagSaver saver;
  // The JSON file was just written, so it serves as a fresh heartbeat too.
  FLAGS_heartbeat_file = FLAGS_json_file_path;
  config.filter_servers = 1;
  bool extending = false;
  extend_answers_if_fresh(kConfigFd, json_file_mtime(), extending);
  EXPECT_TRUE(extending);
  EXPECT_GT(config.expires_ns, 1);
  EXPECT_EQ(config.filter_servers, 1);
}

TEST_F(DnsLoaderTest, NodeModeReload_FailedFile_WaitsForChange) {
  gflags::FlagSaver saver;
  FLAGS_pin_dir = "/unused";
  FLAGS_reload_names = true;
  std::optional<std::filesystem::file_time_type> json_mtime;
  std::optional<std::filesystem::file_time_type> failed_json_mtime;
  std::ofstream(FLAGS_json_file_path) << "not json";
  reload_map_if_changed(42, kConfigFd, json_mtime, failed_json_mtime);
  ASSERT_TRUE(failed_json_mtime);
  std::ofstream(FLAGS_json_file_path) << R"({"new.test":{}})";
  std::filesystem::last_write_time(FLAGS_json_file_path, *failed_json_mtime);
  reload_map_if_changed(42, kConfigFd, json_mtime, failed_json_mtime);
  EXPECT_TRUE(entries.empty());
  std::filesystem::last_write_time(
      FLAGS_json_file_path, *failed_json_mtime + 1s);
  reload_map_if_changed(42, kConfigFd, json_mtime, failed_json_mtime);
  EXPECT_EQ(entries.size(), 1);
  EXPECT_TRUE(json_mtime);
}

TEST_F(DnsLoaderTest, NodeModeReload_MissingFile_LoadedOnceItAppears) {
  gflags::FlagSaver saver;
  FLAGS_pin_dir = "/unused";
  FLAGS_reload_names = true;
  std::optional<std::filesystem::file_time_type> json_mtime;
  std::optional<std::filesystem::file_time_type> failed_json_mtime;
  unlink(FLAGS_json_file_path.c_str());
  reload_map_if_changed(42, kConfigFd, json_mtime, failed_json_mtime);
  EXPECT_FALSE(json_mtime);
  std::ofstream(FLAGS_json_file_path) << R"({"new.test":{}})";
  reload_map_if_changed(42, kConfigFd, json_mtime, failed_json_mtime);
  EXPECT_TRUE(json_mtime);
  EXPECT_EQ(entries.size(), 1);
}

TEST(NodeModeTest, CheckPinDir_RemovedOrReplaced_Throws) {
  gflags::FlagSaver saver;
  char dir[] = "/tmp/dns-loader-pins-XXXXXX";
  ASSERT_NE(mkdtemp(dir), nullptr);
  FLAGS_pin_dir = dir;
  const int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  ASSERT_GE(fd, 0);
  EXPECT_NO_THROW(check_pin_dir(fd));
  ASSERT_EQ(rmdir(dir), 0);
  EXPECT_THROW(check_pin_dir(fd), std::runtime_error);
  ASSERT_EQ(mkdir(dir, 0700), 0);
  EXPECT_THROW(check_pin_dir(fd), std::runtime_error);
  close(fd);
  rmdir(dir);
}

namespace {
DnsServerKey serverKey(const char* ipv6) {
  DnsServerKey key{};
  EXPECT_EQ(inet_pton(AF_INET6, ipv6, key.data()), 1) << ipv6;
  return key;
}
} // namespace

class DnsServersTest : public ::testing::Test {
 protected:
  void SetUp() override {
    char path[] = "/tmp/dns-loader-resolv-XXXXXX";
    const int fd = mkstemp(path);
    ASSERT_GE(fd, 0);
    close(fd);
    resolv_conf_ = path;
  }
  void TearDown() override {
    unlink(resolv_conf_.c_str());
  }
  std::set<DnsServerKey> parseAuto(const std::string& resolv_conf) {
    std::ofstream(resolv_conf_) << resolv_conf;
    return parse_dns_servers("auto", resolv_conf_);
  }
  std::string resolv_conf_;
};

TEST_F(DnsServersTest, Parse_EmptyFlag_NoServers) {
  EXPECT_EQ(parse_dns_servers("", resolv_conf_), std::set<DnsServerKey>{});
}

TEST_F(DnsServersTest, Parse_List_Ipv4AsIpv4MappedIpv6) {
  EXPECT_EQ(
      parse_dns_servers("10.96.0.10,fd00:10:96::a", resolv_conf_),
      (std::set<DnsServerKey>{
          serverKey("::ffff:10.96.0.10"), serverKey("fd00:10:96::a")}));
}

TEST_F(DnsServersTest, Parse_InvalidListEntry_Throws) {
  for (const auto* list :
       {"kube-dns", "10.96.0.300", "10.96.0.10,", "10.96.0.10,auto"}) {
    SCOPED_TRACE(list);
    EXPECT_THROW(parse_dns_servers(list, resolv_conf_), std::runtime_error);
  }
}

TEST_F(DnsServersTest, Parse_MoreThanMapSize_Throws) {
  std::string list = "10.0.0.0";
  for (int i = 1; i < MAX_DNS_SERVERS; i++) {
    list += fmt::format(",10.0.0.{}", i);
  }
  EXPECT_EQ(parse_dns_servers(list, resolv_conf_).size(), MAX_DNS_SERVERS);
  EXPECT_THROW(
      parse_dns_servers(list + ",10.0.1.0", resolv_conf_), std::runtime_error);
}

TEST_F(DnsServersTest, Parse_Auto_ReadsNameserverLines) {
  EXPECT_EQ(
      parseAuto(
          "# nameserver 192.0.2.1\n"
          "; nameserver 192.0.2.2\n"
          "search default.svc.cluster.local svc.cluster.local\n"
          "nameserver 10.96.0.10\n"
          "nameserver\tfd00:10:96::a\n"
          "options ndots:5\n"),
      (std::set<DnsServerKey>{
          serverKey("::ffff:10.96.0.10"), serverKey("fd00:10:96::a")}));
}

TEST_F(DnsServersTest, Parse_AutoWithoutValidNameservers_Throws) {
  for (const auto* resolv_conf :
       {"search svc.cluster.local\noptions ndots:5\n",
        "nameserver 10.96.0.10\nnameserver kube-dns\n",
        "nameserver\n"}) {
    SCOPED_TRACE(resolv_conf);
    EXPECT_THROW(parseAuto(resolv_conf), std::runtime_error);
  }
  EXPECT_THROW(
      parse_dns_servers("auto", resolv_conf_ + ".missing"), std::runtime_error);
}

TEST(NodeModeTest, LinkPinName_DottedNetns_ReplacesDots) {
  EXPECT_EQ(link_pin_name("cni-1a.2b.3c"), "cni-1a_2b_3c");
  EXPECT_EQ(link_pin_name("pod_1"), "pod_1");
}

TEST(NodeModeTest, ListDir_Dotfiles_Skipped) {
  char dir[] = "/tmp/dns-loader-netns-XXXXXX";
  ASSERT_NE(mkdtemp(dir), nullptr);
  for (const auto* name : {"cni-1", "cni-2.3", ".tmp"}) {
    std::ofstream(std::string(dir) + "/" + name);
  }
  EXPECT_EQ(list_dir(dir), (std::set<std::string>{"cni-1", "cni-2.3"}));
  std::filesystem::remove_all(dir);
  EXPECT_THROW(list_dir(dir), std::filesystem::filesystem_error);
}

TEST(NodeModeTest, StaleLinkPins_PinsWithoutNetns_Returned) {
  EXPECT_EQ(
      stale_link_pins(
          {"cni-1", "cni-2_3", "gone"}, {"cni-1", "cni-2.3", "new"}),
      (std::vector<std::string>{"gone"}));
}

TEST(NodeModeTest, NetnsLog_RepeatedMessage_LoggedOnce) {
  NetnsLog log;
  const auto now = std::chrono::steady_clock::now();
  EXPECT_TRUE(log.should_log("pod1", "error", now));
  EXPECT_FALSE(log.should_log("pod1", "error", now + 1h));
  EXPECT_TRUE(log.should_log("pod2", "error", now));
}

TEST(NodeModeTest, NetnsLog_ChangedMessage_AtMostOncePerPeriod) {
  NetnsLog log;
  const auto now = std::chrono::steady_clock::now();
  EXPECT_TRUE(log.should_log("pod1", "first", now));
  EXPECT_FALSE(log.should_log("pod1", "second", now + 59s));
  EXPECT_TRUE(log.should_log("pod1", "second", now + 60s));
}

TEST(NodeModeTest, NetnsLog_GoneNetns_LoggedAgain) {
  NetnsLog log;
  const auto now = std::chrono::steady_clock::now();
  EXPECT_TRUE(log.should_log("pod1", "error", now));
  EXPECT_TRUE(log.should_log("pod2", "error", now));
  log.keep_only({"pod1"});
  EXPECT_FALSE(log.should_log("pod1", "error", now + 1s));
  EXPECT_TRUE(log.should_log("pod2", "error", now + 1s));
}

TEST(RouteTest, Loopback_LocalOnLo) {
  const int lo = static_cast<int>(if_nametoindex("lo"));
  for (const auto& [family, address] : std::vector<std::pair<int, std::string>>{
           {AF_INET, "127.0.0.1"}, {AF_INET6, "::1"}}) {
    SCOPED_TRACE(address);
    const auto route = route_to(family, address);
    EXPECT_EQ(route.error, "");
    EXPECT_EQ(route.ifindex, lo);
    EXPECT_EQ(route.type, RTN_LOCAL);
    EXPECT_FALSE(route.gateway);
  }
}

TEST(RouteTest, UnsupportedFamilyOrMalformedAddress_Error) {
  EXPECT_EQ(
      route_to(AF_UNIX, "127.0.0.1").error,
      fmt::format("Unsupported address family {}", AF_UNIX));
  for (const auto& [family, address] : std::vector<std::pair<int, std::string>>{
           {AF_INET, "::1"},
           {AF_INET6, "127.0.0.1"},
           {AF_INET, "192.0.2.300"}}) {
    SCOPED_TRACE(address);
    EXPECT_EQ(
        route_to(family, address).error,
        fmt::format("Invalid address \"{}\"", address));
  }
}

TEST(RouteTest, ErrorReply_Message) {
  int fds[2];
  ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, fds), 0);
  struct {
    nlmsghdr header;
    nlmsgerr error;
  } reply{};
  reply.header.nlmsg_len = sizeof(reply);
  reply.header.nlmsg_type = NLMSG_ERROR;
  reply.header.nlmsg_seq = kRouteSeq;
  reply.error.error = -ENETUNREACH;
  ASSERT_EQ(
      send(fds[1], &reply, sizeof(reply), 0),
      static_cast<ssize_t>(sizeof(reply)));
  Route route;
  EXPECT_EQ(
      receive_route(fds[0], route),
      std::generic_category().message(ENETUNREACH));
  close(fds[0]);
  close(fds[1]);
}

class UpdateLinkTest : public ::testing::Test {
 protected:
  void SetUp() override {
    char dir[] = "/tmp/dns-loader-links-XXXXXX";
    ASSERT_NE(mkdtemp(dir), nullptr);
    dir_ = dir;
    pin_ = dir_ + "/pod1";
    link_info = {};
    link_info.prog_id = 1;
    link_info.tcx.ifindex = 2;
    prog_get_error = link_update_error = 0;
    link_updates.clear();
    node_.prog.fd = 7;
    node_.prog.id = 2;
    node_.answering = true;
    FLAGS_migrate_pinned_links = true;
    FLAGS_cleanup_pinned_links = true;
    pin();
  }
  void TearDown() override {
    std::filesystem::remove_all(dir_);
    pin_fds.clear();
  }
  // A regular file stands in for the link pin, which update_link only unlinks.
  void pin() {
    ASSERT_TRUE(std::ofstream(pin_).good());
  }
  bool pinned() const {
    return std::filesystem::exists(pin_);
  }
  bool update() {
    return update_link(
        node_,
        "pod1",
        pin_,
        kLinkFd,
        node_.prog,
        true,
        std::chrono::steady_clock::now());
  }
  gflags::FlagSaver flags_;
  std::string dir_;
  std::string pin_;
  NodeLinks node_;
};

TEST_F(UpdateLinkTest, BothFlagsOff_LeavesOlderAndDeadLinksAlone) {
  FLAGS_migrate_pinned_links = FLAGS_cleanup_pinned_links = false;
  EXPECT_TRUE(update());
  link_info.tcx.ifindex = 0;
  EXPECT_TRUE(update());
  EXPECT_TRUE(pinned());
  EXPECT_TRUE(link_updates.empty());
}

TEST_F(UpdateLinkTest, CleanupOnly_KeepsOlderLiveLink) {
  FLAGS_migrate_pinned_links = false;
  EXPECT_TRUE(update());
  EXPECT_TRUE(pinned());
  EXPECT_TRUE(link_updates.empty());
}

TEST_F(UpdateLinkTest, MigrationOnly_KeepsDeadAndRedundantLinks) {
  FLAGS_cleanup_pinned_links = false;
  for (const int err : {ENOLINK, EEXIST}) {
    SCOPED_TRACE(err);
    link_update_error = err;
    EXPECT_TRUE(update());
    EXPECT_TRUE(pinned());
  }
  EXPECT_EQ(link_updates.size(), 2);
  link_info.tcx.ifindex = 0;
  EXPECT_TRUE(update());
  EXPECT_TRUE(pinned());
}

TEST_F(UpdateLinkTest, Reconcile_StalePinRequiresCleanup) {
  FLAGS_pin_dir = dir_;
  FLAGS_netns_dir = dir_ + "/netns";
  std::filesystem::create_directory(FLAGS_netns_dir);
  std::filesystem::create_directory(dir_ + "/links");
  std::filesystem::create_directory(dir_ + "/reply_links");
  std::filesystem::rename(pin_, dir_ + "/links/pod1");
  pin_ = dir_ + "/links/pod1";
  FLAGS_cleanup_pinned_links = false;
  reconcile_links(node_);
  EXPECT_TRUE(pinned());
  FLAGS_cleanup_pinned_links = true;
  reconcile_links(node_);
  EXPECT_FALSE(pinned());
}

TEST_F(UpdateLinkTest, DeviceGone_UnpinnedToAttachAgain) {
  FLAGS_migrate_pinned_links = false;
  link_info.tcx.ifindex = 0;
  EXPECT_FALSE(update());
  EXPECT_FALSE(pinned());
  EXPECT_TRUE(link_updates.empty());
}

TEST_F(UpdateLinkTest, CurrentProgram_Kept) {
  link_info.prog_id = node_.prog.id;
  EXPECT_TRUE(update());
  EXPECT_TRUE(pinned());
  EXPECT_TRUE(link_updates.empty());
}

TEST_F(UpdateLinkTest, OlderProgram_ReplacedOnlyIfStillLinked) {
  FLAGS_cleanup_pinned_links = false;
  EXPECT_TRUE(update());
  EXPECT_TRUE(pinned());
  ASSERT_EQ(link_updates.size(), 1);
  EXPECT_EQ(link_updates[0].link_fd, kLinkFd);
  EXPECT_EQ(link_updates[0].prog_fd, node_.prog.fd);
  EXPECT_EQ(link_updates[0].flags, BPF_F_REPLACE);
  EXPECT_EQ(link_updates[0].old_prog_id, link_info.prog_id);
}

TEST_F(UpdateLinkTest, OlderProgram_KeptWhileCurrentNotAnswering) {
  node_.answering = false;
  EXPECT_TRUE(update());
  EXPECT_TRUE(pinned());
  EXPECT_TRUE(link_updates.empty());
}

TEST_F(UpdateLinkTest, OlderProgramFreed_Kept) {
  prog_get_error = ENOENT;
  EXPECT_TRUE(update());
  EXPECT_TRUE(pinned());
  EXPECT_TRUE(link_updates.empty());
}

TEST_F(UpdateLinkTest, MoveFailure_UnpinsOnlyDeadOrDuplicateLinks) {
  for (const auto& [error, kept] :
       {std::pair{ENOLINK, false},
        std::pair{EEXIST, false},
        std::pair{EPERM, true},
        std::pair{EINVAL, true}}) {
    SCOPED_TRACE(error);
    pin();
    link_update_error = error;
    EXPECT_TRUE(update());
    EXPECT_EQ(pinned(), kept);
  }
}

class SharedMapsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    char dir[] = "/tmp/dns-loader-maps-XXXXXX";
    ASSERT_NE(mkdtemp(dir), nullptr);
    FLAGS_pin_dir = dir;
    skel_.reset(dns_tc_bpf__open());
    ASSERT_TRUE(skel_);
    maps_ = {{
        {skel_->maps.dns_redirect, "redirect_v1"},
        {skel_->maps.dns_redirect_flows, "redirect_flows_v1"},
        {skel_->maps.dns_redirect_stats, "redirect_stats_v1"},
    }};
    pinned_maps.clear();
    pinned_values.clear();
    for (const auto& shared : maps_) {
      const auto path = shared_map_path(shared);
      ASSERT_TRUE(std::ofstream(path).good());
      auto& info = pinned_maps[path];
      info.type = bpf_map__type(shared.map);
      info.key_size = bpf_map__key_size(shared.map);
      info.value_size = bpf_map__value_size(shared.map);
      info.max_entries = bpf_map__max_entries(shared.map);
      info.map_flags = bpf_map__map_flags(shared.map);
    }
  }
  void TearDown() override {
    std::filesystem::remove_all(FLAGS_pin_dir);
    pin_fds.clear();
  }
  bpf_map_info& pinned(size_t i) {
    return pinned_maps[shared_map_path(maps_[i])];
  }
  // Whether each map's pin is still there, and whether loading pins the map
  // at it
  void expectPins(bool kept, bool pinning) {
    for (const auto& shared : maps_) {
      SCOPED_TRACE(shared.pin);
      const auto path = shared_map_path(shared);
      EXPECT_EQ(std::filesystem::exists(path), kept);
      const char* pin_path = bpf_map__pin_path(shared.map);
      EXPECT_EQ(pin_path ? pin_path : "", pinning ? path : "");
    }
  }
  // The write that zeroes the pinned redirect_v1
  std::map<std::string, std::vector<uint8_t>> zeroedConfig() {
    const auto path = shared_map_path(maps_[0]);
    return {{path, std::vector<uint8_t>(pinned(0).value_size)}};
  }
  gflags::FlagSaver flags_;
  std::unique_ptr<dns_tc_bpf, decltype(&dns_tc_bpf__destroy)> skel_{
      nullptr,
      dns_tc_bpf__destroy};
  std::array<SharedMap, 3> maps_{};
};

TEST_F(SharedMapsTest, CompatiblePins_Reused) {
  EXPECT_EQ(share_redirect_maps(maps_, true), std::nullopt);
  EXPECT_TRUE(pinned_values.empty());
  expectPins(true, true);
}

TEST_F(SharedMapsTest, MismatchedSizeTypeOrFlags_ConfigZeroedAndPinsReplaced) {
  const std::vector<std::tuple<const char*, size_t, void (*)(bpf_map_info&)>>
      mismatches{
          {"max_entries",
           1,
           [](bpf_map_info& info) { info.max_entries = 100; }},
          {"value_size", 0, [](bpf_map_info& info) { info.value_size -= 8; }},
          {"type",
           2,
           [](bpf_map_info& info) { info.type = BPF_MAP_TYPE_ARRAY; }},
          {"flags",
           1,
           [](bpf_map_info& info) { info.map_flags ^= BPF_F_NO_COMMON_LRU; }},
      };
  for (const auto& [field, map, mismatch] : mismatches) {
    SCOPED_TRACE(field);
    TearDown();
    SetUp();
    mismatch(pinned(map));
    EXPECT_EQ(share_redirect_maps(maps_, true), std::nullopt);
    EXPECT_EQ(pinned_values, zeroedConfig());
    expectPins(false, true);
  }
}

TEST_F(SharedMapsTest, NoConfig_ZeroesRedirectV1) {
  EXPECT_EQ(share_redirect_maps(maps_, false), std::nullopt);
  EXPECT_EQ(pinned_values, zeroedConfig());
  expectPins(true, false);
  pinned_values.clear();
  std::filesystem::remove(shared_map_path(maps_[0]));
  EXPECT_EQ(share_redirect_maps(maps_, false), std::nullopt);
  EXPECT_TRUE(pinned_values.empty());
}

class ReplyLinkTest : public UpdateLinkTest {
 protected:
  void SetUp() override {
    UpdateLinkTest::SetUp();
    FLAGS_pin_dir = dir_;
    FLAGS_netns_dir = dir_ + "/netns";
    for (const auto* sub : {"/netns", "/links", "/reply_links"}) {
      std::filesystem::create_directory(dir_ + sub);
    }
    ASSERT_TRUE(std::ofstream(FLAGS_netns_dir + "/pod1").good());
    node_.reply = {8, 3};
    opened_pins.clear();
    pinned_links.clear();
  }
  // A live link to program prog_id, pinned at <pin_dir>/<pin>
  std::string pinLink(const std::string& pin, uint32_t prog_id) {
    const auto path = dir_ + "/" + pin;
    EXPECT_TRUE(std::ofstream(path).good());
    pinned_links[path].prog_id = prog_id;
    pinned_links[path].tcx.ifindex = 2;
    return path;
  }
};

TEST_F(ReplyLinkTest, ReplyLink_MovedToReplyProgramOnceAnswering) {
  const auto reply = pinLink("reply_links/pod1", 11);
  const auto egress = pinLink("links/pod1", 1);
  node_.answering = false;
  reconcile_links(node_);
  EXPECT_EQ(opened_pins, (std::vector<std::string>{reply, egress}));
  EXPECT_TRUE(link_updates.empty());
  node_.answering = true;
  reconcile_links(node_);
  ASSERT_EQ(link_updates.size(), 2);
  EXPECT_EQ(link_updates[0].prog_fd, node_.reply.fd);
  EXPECT_EQ(link_updates[0].flags, BPF_F_REPLACE);
  EXPECT_EQ(link_updates[0].old_prog_id, 11);
  EXPECT_EQ(link_updates[1].prog_fd, node_.prog.fd);
  EXPECT_EQ(link_updates[1].old_prog_id, 1);
}

TEST_F(ReplyLinkTest, MoveFailure_UnpinsOnlyDeadOrDuplicateReplyLinks) {
  for (const auto& [error, kept] :
       {std::pair{ENOLINK, false},
        std::pair{EEXIST, false},
        std::pair{EPERM, true}}) {
    SCOPED_TRACE(error);
    const auto reply = pinLink("reply_links/pod1", 11);
    link_update_error = error;
    reconcile_links(node_);
    EXPECT_EQ(std::filesystem::exists(reply), kept);
  }
}

TEST_F(ReplyLinkTest, NoReplyLink_EgressLinkOnlyUnpinnedIfDeviceGone) {
  const auto egress = pinLink("links/pod1", 1);
  reconcile_links(node_);
  EXPECT_EQ(
      opened_pins,
      (std::vector<std::string>{dir_ + "/reply_links/pod1", egress}));
  EXPECT_TRUE(link_updates.empty());
  EXPECT_TRUE(std::filesystem::exists(egress));
  pinned_links[egress].tcx.ifindex = 0;
  reconcile_links(node_);
  EXPECT_FALSE(std::filesystem::exists(egress));
  pinLink("links/pod1", 1);
  node_.reply.fd = -1;
  reconcile_links(node_);
  EXPECT_EQ(link_updates.size(), 1);
  EXPECT_TRUE(std::filesystem::exists(egress));
}

TEST_F(ReplyLinkTest, Cleanup_ReplyPinsRemovedWithoutConfigOrNetns) {
  const auto egress = pinLink("links/pod1", node_.prog.id);
  const auto reply = pinLink("reply_links/pod1", node_.reply.id);
  const auto gone = pinLink("reply_links/gone", node_.reply.id);
  FLAGS_cleanup_pinned_links = false;
  node_.reply.fd = -1;
  reconcile_links(node_);
  EXPECT_TRUE(std::filesystem::exists(gone));
  FLAGS_cleanup_pinned_links = true;
  node_.reply.fd = 8;
  reconcile_links(node_);
  EXPECT_TRUE(std::filesystem::exists(reply));
  EXPECT_FALSE(std::filesystem::exists(gone));
  node_.reply.fd = -1;
  reconcile_links(node_);
  EXPECT_FALSE(std::filesystem::exists(reply));
  EXPECT_TRUE(std::filesystem::exists(egress));
}

TEST_F(ReplyLinkTest, OnLinkWarning_OncePerNetns) {
  const auto now = std::chrono::steady_clock::now();
  const std::string warning = "on-link";
  ASSERT_TRUE(node_.on_link_log.should_log("pod1", warning, now));
  ASSERT_TRUE(node_.on_link_log.should_log("gone", warning, now));
  reconcile_links(node_);
  reconcile_links(node_);
  EXPECT_FALSE(node_.on_link_log.should_log("pod1", warning, now));
  EXPECT_TRUE(node_.on_link_log.should_log("gone", warning, now));
}

TEST(NodeModeTest, OnLinkServers_LocalNotOnLink) {
  const int lo = static_cast<int>(if_nametoindex("lo"));
  EXPECT_EQ(
      on_link_servers({serverKey("::ffff:127.0.0.1"), serverKey("::1")}, lo),
      "");
}

TEST_F(DnsLoaderTest, Load_Srv_EncodedAsRrset) {
  ASSERT_FALSE(loadWithRrsets(R"({"_http._tcp.Web.ns.svc.cluster.local":{
      "ttl":30,
      "SRV":[
        {"priority":0,"weight":100,"port":80,"target":"web.ns.svc.cluster.local"},
        {"priority":1,"weight":0,"port":8080,"target":"web-0.Web.ns.svc.cluster.local."},
        {"priority":2,"weight":5,"port":53,"target":"db.example.com"}]}})"));
  const auto name = nameKey("_http._tcp.web.ns.svc.cluster.local");
  // Each record's fixed fields, priority, weight and port, then its target,
  // which is not compressed
  std::vector<uint8_t> expected;
  for (const auto& part : std::vector<std::vector<uint8_t>>{
           {0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 30, 0, 32, 0, 0, 0, 100, 0, 80},
           wireName("web.ns.svc.cluster.local"),
           {0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 30, 0, 38, 0, 1, 0, 0, 0x1f, 0x90},
           wireName("web-0.web.ns.svc.cluster.local"),
           {0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 30, 0, 22, 0, 2, 0, 5, 0, 53},
           wireName("db.example.com")}) {
    expected.insert(expected.end(), part.begin(), part.end());
  }
  ASSERT_EQ(rrsets.size(), 1);
  const auto& rrset = rrsets.at({name, 33});
  ASSERT_EQ(rrset.count, 3);
  EXPECT_EQ(
      (std::vector<uint16_t>(rrset.ends, rrset.ends + 3)),
      (std::vector<uint16_t>{44, 94, 128}));
  EXPECT_EQ(std::vector<uint8_t>(rrset.data, rrset.data + 128), expected);
  // Other query types get empty answers in a zone.
  EXPECT_EQ(entries.count(name), 1);
}

TEST_F(DnsLoaderTest, Load_Srv_InvalidRecords_PreserveRrsets) {
  const std::string valid =
      R"({"_x._tcp.keep.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"keep.test"}]}})";
  ASSERT_FALSE(loadWithRrsets(valid));
  for (
      const auto& invalid : std::vector<std::string>{
          R"({"_x._tcp.keep.test":{"SRV":{}}})",
          R"({"_x._tcp.keep.test":{"SRV":[{"priority":0,"weight":0,"port":65536,"target":"keep.test"}]}})",
          R"({"_x._tcp.keep.test":{"SRV":[{"priority":0,"weight":0,"port":1}]}})",
          R"({"_x._tcp.keep.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"keep.test","x":1}]}})",
          R"({"_x._tcp.keep.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"a..test"}]}})",
          R"({"_x._tcp.keep.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"a.test.."}]}})"}) {
    SCOPED_TRACE(invalid);
    EXPECT_TRUE(loadWithRrsets(invalid));
    ASSERT_EQ(rrsets.size(), 1);
    EXPECT_EQ(rrsets.begin()->second.count, 1);
  }
  // Without the dns_rrsets map
  EXPECT_TRUE(load(valid));
}

TEST_F(DnsLoaderTest, Load_Srv_Over1024Bytes_KeepsFirstRecordsThatFit) {
  // 16 records of 60 bytes, 42 of them the target, take 960 of the 1024 bytes.
  // The next record, of 88 bytes, does not fit, and the 29-byte record after
  // it is dropped too.
  std::vector<std::string> targets(16, std::string(35, 'a') + ".test");
  targets.push_back(std::string(63, 'b') + ".test");
  targets.push_back("keep.test");
  testing::internal::CaptureStderr();
  const auto error = loadWithRrsets(srvNames(targets));
  const auto log = testing::internal::GetCapturedStderr();
  ASSERT_FALSE(error);
  const auto& rrset = rrsets.at({nameKey("_x._tcp.keep.test"), 33});
  EXPECT_EQ(rrset.count, 16);
  EXPECT_EQ(rrset.ends[15], 16 * 60);
  EXPECT_NE(
      log.find("Dropped 2 of 18 SRV records for hostname _x._tcp.keep.test"),
      std::string::npos);
}

TEST_F(DnsLoaderTest, Load_Srv_OverRecordCap_KeepsFirstRecords) {
  // Distinct targets in reverse sorted order, whose 33 records of 28 bytes
  // would fit in the byte limit
  std::vector<std::string> targets;
  for (int i = MAX_RRSET_RRS; i >= 0; i--) {
    targets.push_back(fmt::format("t{:02}.test", i));
  }
  ASSERT_FALSE(loadWithRrsets(srvNames(targets)));
  const auto& rrset = rrsets.at({nameKey("_x._tcp.keep.test"), 33});
  // A record's target follows 18 bytes of fixed fields, priority, weight and
  // port.
  std::vector<std::vector<uint8_t>> kept;
  for (uint32_t i = 0; i < rrset.count; i++) {
    kept.emplace_back(
        rrset.data + (i ? rrset.ends[i - 1] : 0) + 18,
        rrset.data + rrset.ends[i]);
  }
  std::vector<std::vector<uint8_t>> expected;
  for (int i = 0; i < MAX_RRSET_RRS; i++) {
    expected.push_back(wireName(targets[i]));
  }
  EXPECT_EQ(kept, expected);
}

TEST_F(DnsLoaderTest, Load_Srv_InvalidRecordAfterLimits_PreservesRrsets) {
  ASSERT_FALSE(loadWithRrsets(srvNames({"keep.test"})));
  // Valid records beyond the limit (11 records of 88 bytes fit in the byte
  // limit), then an invalid one
  for (auto [limit, targets] :
       std::vector<std::pair<std::string, std::vector<std::string>>>{
           {"record cap",
            std::vector<std::string>(MAX_RRSET_RRS + 1, "keep.test")},
           {"byte limit",
            std::vector<std::string>(12, std::string(63, 'a') + ".test")}}) {
    targets.push_back("a..test");
    SCOPED_TRACE(limit);
    const auto error = loadWithRrsets(srvNames(targets));
    ASSERT_TRUE(error);
    EXPECT_NE(
        error->find("Invalid SRV record for hostname"), std::string::npos);
    EXPECT_EQ(rrsets.at({nameKey("_x._tcp.keep.test"), 33}).count, 1);
  }
}

TEST_F(DnsLoaderTest, Load_StaleRrsets_Removed) {
  ASSERT_FALSE(loadWithRrsets(
      R"({"_x._tcp.a.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"a.test"}]}})"));
  ASSERT_FALSE(loadWithRrsets(
      R"({"_x._tcp.b.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"b.test"}]}})"));
  ASSERT_EQ(rrsets.size(), 1);
  EXPECT_EQ(rrsets.begin()->first.first, nameKey("_x._tcp.b.test"));
  ASSERT_FALSE(loadWithRrsets("{}"));
  EXPECT_TRUE(rrsets.empty());
}

TEST_F(DnsLoaderTest, Load_Cname_ForEveryType) {
  ASSERT_FALSE(loadWithRrsets(
      R"({"ext.ns.svc.cluster.local":{"CNAME":"DB.example.com.","ttl":30}})"));
  const auto name = nameKey("ext.ns.svc.cluster.local");
  const std::vector<uint8_t> expected{
      0xc0, 12, 0,   5,   0,   1,   0,   0,   0,   30, 0,   16,  2,   'd',
      'b',  7,  'e', 'x', 'a', 'm', 'p', 'l', 'e', 3,  'c', 'o', 'm', 0};
  ASSERT_EQ(rrsets.size(), 1);
  const auto& rrset = rrsets.at({name, DNS_RRSET_ANY_TYPE});
  ASSERT_EQ(rrset.count, 1);
  ASSERT_EQ(rrset.ends[0], expected.size());
  EXPECT_EQ(std::vector<uint8_t>(rrset.data, rrset.data + 28), expected);
  // dns_map would answer A and AAAA queries.
  EXPECT_TRUE(entries.empty());
}

TEST_F(DnsLoaderTest, Load_Cname_WithListedTargetsAddresses) {
  ASSERT_FALSE(loadWithRrsets(R"({
      "ext.ns.svc.cluster.local":{"CNAME":"web.ns.svc.cluster.local","ttl":30},
      "web.ns.svc.cluster.local":{"A":["10.96.0.10"],"AAAA":["fd00::a"],"ttl":5}})"));
  const auto name = nameKey("ext.ns.svc.cluster.local");
  // "web" and a pointer to ns.svc.cluster.local, 4 bytes into the question
  const std::vector<uint8_t> cname{
      0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 6, 3, 'w', 'e', 'b', 0xc0, 16};
  // The target in the CNAME record, after 12 bytes of header, 26 of name, 4
  // of type and class, and 12 of the CNAME record's fixed fields, owns the
  // addresses.
  const std::vector<uint8_t> a{
      0xc0, 54, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 10, 96, 0, 10};
  std::vector<uint8_t> aaaa{0xc0, 54, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16};
  in6_addr address{};
  ASSERT_EQ(inet_pton(AF_INET6, "fd00::a", &address), 1);
  aaaa.insert(aaaa.end(), address.s6_addr, address.s6_addr + 16);
  const auto records = [&](uint16_t type) {
    const auto& rrset = rrsets.at({name, type});
    return std::vector<uint8_t>(
        rrset.data, rrset.data + rrset.ends[rrset.count - 1]);
  };
  ASSERT_EQ(rrsets.size(), 3);
  EXPECT_EQ(records(DNS_RRSET_ANY_TYPE), cname);
  auto expected = cname;
  expected.insert(expected.end(), a.begin(), a.end());
  EXPECT_EQ(records(1), expected);
  expected = cname;
  expected.insert(expected.end(), aaaa.begin(), aaaa.end());
  EXPECT_EQ(records(28), expected);
}

TEST_F(DnsLoaderTest, Load_CnameOwnerWithTrailingDot_TargetOwnsAddress) {
  ASSERT_FALSE(loadWithRrsets(R"({
      "ext.test.":{"CNAME":"a.test","ttl":30},
      "a.test":{"A":["192.0.2.1"],"ttl":5}})"));
  // The CNAME's target, "a" and a pointer to test, starts after 12 bytes of
  // header, 10 of name, 4 of type and class, and 12 of fixed fields.
  const std::vector<uint8_t> expected{
      0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 4, 1,   'a', 0xc0, 16,
      0xc0, 38, 0, 1, 0, 1, 0, 0, 0, 5,  0, 4, 192, 0,   2,    1};
  const auto& rrset = rrsets.at({nameKey("ext.test"), 1});
  ASSERT_EQ(rrset.count, 2);
  EXPECT_EQ(
      std::vector<uint8_t>(rrset.data, rrset.data + rrset.ends[1]), expected);
}

TEST_F(DnsLoaderTest, Load_Cname_Invalid) {
  for (const auto& invalid : std::vector<std::string>{
           R"({"ext.test":{"CNAME":"a.test","A":["192.0.2.1"]}})",
           R"({"ext.test":{"CNAME":"a.test","zone":true}})",
           R"({"ext.test":{"CNAME":["a.test"]}})",
           R"({"ext.test":{"CNAME":"a..test"}})",
           R"({"ext.test":{"CNAME":"a.test.."}})",
           R"({"ext.test":{},"EXT.test":{"CNAME":"a.test"}})"}) {
    SCOPED_TRACE(invalid);
    EXPECT_TRUE(loadWithRrsets(invalid));
    EXPECT_TRUE(rrsets.empty());
  }
}

TEST_F(DnsLoaderTest, Load_MoreRrsetsThanCapacity_KeepsCurrentMaps) {
  rrsets_capacity = 2;
  ASSERT_FALSE(loadWithRrsets(R"({"zone.test":{"zone":true},
      "_x._tcp.zone.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"zone.test"}]}})"));
  const auto zone_len = config.zone_len;
  // One rrset for the SRV name, and two for the CNAME: for every type, and for
  // A with the target's address
  const auto error = loadWithRrsets(R"({
      "_x._tcp.a.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"a.test"}]},
      "ext.test":{"CNAME":"a.test"},
      "a.test":{"A":["192.0.2.1"]}})");
  ASSERT_TRUE(error);
  EXPECT_NE(error->find("Too many SRV and CNAME rrsets"), std::string::npos);
  EXPECT_EQ(entries.size(), 2);
  EXPECT_TRUE(entries.count(nameKey("zone.test")));
  ASSERT_EQ(rrsets.size(), 1);
  EXPECT_TRUE(rrsets.count({nameKey("_x._tcp.zone.test"), 33}));
  EXPECT_EQ(config.zone_len, zone_len);
  // Without its target, the CNAME takes one rrset, and the two fit.
  EXPECT_FALSE(loadWithRrsets(R"({
      "_x._tcp.a.test":{"SRV":[{"priority":0,"weight":0,"port":1,"target":"a.test"}]},
      "ext.test":{"CNAME":"a.test"}})"));
}

TEST_F(DnsLoaderTest, Load_Pass_FlagsNameWithoutRecords) {
  // A ttl may go with pass, though no answer uses it.
  ASSERT_FALSE(loadWithRrsets(R"({
      "ext.ns.svc.cluster.local":{"pass":true,"ttl":30},
      "web.ns.svc.cluster.local":{"pass":false,"A":["10.96.0.10"]}})"));
  dns_record expected{};
  expected.ttl = 30;
  expected.flags = DNS_RECORD_PASS;
  ASSERT_EQ(entries.size(), 2);
  const auto& ext = entries.at(nameKey("ext.ns.svc.cluster.local"));
  EXPECT_EQ(memcmp(&ext, &expected, sizeof(expected)), 0);
  EXPECT_EQ(entries.at(nameKey("web.ns.svc.cluster.local")).flags, 0);
  EXPECT_TRUE(rrsets.empty());
}

TEST_F(DnsLoaderTest, Load_Pass_Invalid) {
  for (
      const auto& invalid : std::vector<std::string>{
          R"({"ext.test":{"pass":1}})",
          R"({"ext.test":{"pass":true,"A":["192.0.2.1"]}})",
          R"({"ext.test":{"pass":true,"CNAME":"a.test"}})",
          R"({"ext.test":{"pass":true,"SRV":[{"priority":0,"weight":0,"port":1,"target":"a.test"}]}})",
          R"({"ext.test":{"pass":true,"zone":true}})"}) {
    SCOPED_TRACE(invalid);
    EXPECT_TRUE(loadWithRrsets(invalid));
    EXPECT_TRUE(entries.empty());
    EXPECT_TRUE(rrsets.empty());
  }
}

namespace {
dns_redirect_target redirectTarget(const char* ipv6, uint16_t port) {
  dns_redirect_target target{};
  EXPECT_EQ(inet_pton(AF_INET6, ipv6, target.addr), 1) << ipv6;
  target.port = htons(port);
  target.up = 1;
  return target;
}

using RedirectTargets = std::array<dns_redirect_target, 2>;

bool sameTargets(
    const RedirectTargets& actual,
    const RedirectTargets& expected) {
  return memcmp(actual.data(), expected.data(), sizeof(expected)) == 0;
}

// Labels of 63 bytes and one of last_label bytes
std::string longName(size_t last_label) {
  const std::string label(63, 'a');
  return label + "." + label + "." + label + "." + std::string(last_label, 'b');
}
} // namespace

TEST(RedirectFlagsTest, ParseRedirectTo_TargetPerFamilyWithPort53ByDefault) {
  const auto v4 = redirectTarget("::ffff:192.0.2.53", 53);
  const auto v6 = redirectTarget("2001:db8::53", 53);
  const dns_redirect_target none{};
  for (const auto& [list, expected] :
       std::vector<std::pair<std::string, RedirectTargets>>{
           {"192.0.2.53", {v4, none}},
           {"192.0.2.53:5353",
            {redirectTarget("::ffff:192.0.2.53", 5353), none}},
           {"[2001:db8::53]", {none, v6}},
           {"[2001:db8::53]:65535",
            {none, redirectTarget("2001:db8::53", 65535)}},
           {"[2001:db8::53],192.0.2.53", {v4, v6}},
           {"169.254.20.10:1",
            {redirectTarget("::ffff:169.254.20.10", 1), none}},
       }) {
    SCOPED_TRACE(list);
    EXPECT_TRUE(sameTargets(parse_redirect_to(list), expected));
  }
}

TEST(RedirectFlagsTest, ParseRedirectTo_Invalid_Throws) {
  for (const auto* list :
       {"dns.example.net",
        "dns.example.net:53",
        "2001:db8::53",
        "[2001:db8::53",
        "[2001:db8::53]5353",
        "[192.0.2.53]",
        "192.0.2.53:0",
        "192.0.2.53:65536",
        "192.0.2.53:x",
        "192.0.2.53:",
        "[2001:db8::53]:0",
        "192.0.2.53,192.0.2.54",
        "[2001:db8::53],[2001:db8::54]:5353",
        "0.0.0.0",
        "[::]",
        "127.0.0.53",
        "[::1]",
        "224.0.0.251",
        "[ff02::fb]",
        "[fe80::53]",
        "[::ffff:192.0.2.53]",
        "",
        "192.0.2.53,",
        ",[2001:db8::53]"}) {
    SCOPED_TRACE(list);
    EXPECT_THROW(parse_redirect_to(list), std::runtime_error);
  }
}

TEST(RedirectFlagsTest, ParseRedirectSuffix_LowercaseWireFormat) {
  EXPECT_EQ(parse_redirect_suffix("Example.NET."), wireName("example.net"));
  EXPECT_EQ(parse_redirect_suffix("example.net"), wireName("example.net"));
  EXPECT_EQ(parse_redirect_suffix(longName(61)).size(), 255);
}

TEST(RedirectFlagsTest, ParseRedirectSuffix_Invalid_Throws) {
  for (const auto& suffix : std::vector<std::string>{
           "",
           ".",
           ".example.net",
           "example..net",
           "example.net..",
           std::string(64, 'a') + ".net",
           longName(62)}) {
    SCOPED_TRACE(suffix);
    EXPECT_THROW(parse_redirect_suffix(suffix), std::runtime_error);
  }
}

class RedirectFlagsCheckTest : public ::testing::Test {
 protected:
  void SetUp() override {
    FLAGS_redirect_suffix = "example.net";
    FLAGS_redirect_to = "192.0.2.53";
    FLAGS_attach_point = "tc";
    FLAGS_pin_dir = "";
    FLAGS_tc_device_name = "eth0";
    FLAGS_dns_servers = "192.0.2.1";
  }
  gflags::FlagSaver flags_;
};

TEST_F(RedirectFlagsCheckTest, DeviceOrNodeMode_Accepted) {
  EXPECT_NO_THROW(check_redirect_flags());
  FLAGS_dns_servers = "";
  EXPECT_NO_THROW(check_redirect_flags());
  FLAGS_pin_dir = "/sys/fs/bpf/bpfdns";
  FLAGS_tc_device_name = "";
  EXPECT_NO_THROW(check_redirect_flags());
  FLAGS_redirect_suffix = FLAGS_redirect_to = "";
  EXPECT_NO_THROW(check_redirect_flags());
}

TEST_F(RedirectFlagsCheckTest, OneFlagXdpOrPinDirWithDevice_Throws) {
  FLAGS_redirect_to = "";
  EXPECT_THROW(check_redirect_flags(), std::runtime_error);
  FLAGS_redirect_to = "192.0.2.53";
  FLAGS_redirect_suffix = "";
  EXPECT_THROW(check_redirect_flags(), std::runtime_error);
  FLAGS_redirect_suffix = "example.net";
  FLAGS_attach_point = "xdp";
  EXPECT_THROW(check_redirect_flags(), std::runtime_error);
  FLAGS_attach_point = "tc";
  FLAGS_pin_dir = "/sys/fs/bpf/bpfdns";
  try {
    check_redirect_flags();
    ADD_FAILURE() << "--pin_dir and --tc_device_name accepted";
  } catch (const std::runtime_error& ex) {
    EXPECT_STREQ(
        ex.what(),
        "--redirect_suffix does not go with --pin_dir and --tc_device_name");
  }
}

TEST_F(
    RedirectFlagsCheckTest,
    Lease_NeedsPinDirAndOver1s_IgnoredWithoutSuffix) {
  FLAGS_redirect_lease_s = 2;
  EXPECT_THROW(check_redirect_flags(), std::runtime_error);
  FLAGS_pin_dir = "/sys/fs/bpf/bpfdns";
  FLAGS_tc_device_name = "";
  EXPECT_NO_THROW(check_redirect_flags());
  FLAGS_redirect_lease_s = 1;
  EXPECT_THROW(check_redirect_flags(), std::runtime_error);
  FLAGS_redirect_suffix = FLAGS_redirect_to = "";
  EXPECT_NO_THROW(check_redirect_flags());
}

TEST_F(RedirectFlagsCheckTest, NamesFile_OptionalOnlyWithRedirectInDeviceMode) {
  FLAGS_json_file_path = "";
  EXPECT_FALSE(load_map_from_json(42, kConfigFd));
  FLAGS_pin_dir = "/sys/fs/bpf/bpfdns";
  EXPECT_TRUE(load_map_from_json(42, kConfigFd));
  FLAGS_pin_dir = "";
  FLAGS_redirect_suffix = FLAGS_redirect_to = "";
  EXPECT_TRUE(load_map_from_json(42, kConfigFd));
}

TEST(RedirectConfigTest, WriteRedirect_SuffixTargetsAndReroute) {
  const auto suffix = wireName("example.net");
  const RedirectTargets targets{
      redirectTarget("::ffff:192.0.2.53", 5353),
      redirectTarget("2001:db8::53", 53)};
  redirect_config = {};
  redirect_config.expires_ns = 5;
  ASSERT_TRUE(write_redirect(kRedirectFd, {suffix, targets}, true));
  dns_redirect_config expected{};
  expected.suffix_len = suffix.size();
  expected.reroute = 1;
  std::copy(suffix.begin(), suffix.end(), expected.suffix);
  std::copy(targets.begin(), targets.end(), expected.targets);
  EXPECT_EQ(memcmp(&redirect_config, &expected, sizeof(expected)), 0);
}

TEST(RedirectConfigTest, RenewRedirectLease_OnlyExpiresWithLease) {
  gflags::FlagSaver saver;
  const auto suffix = wireName("example.net");
  redirect_config = {};
  redirect_config.expires_ns = 5;
  redirect_config.suffix_len = suffix.size();
  std::copy(suffix.begin(), suffix.end(), redirect_config.suffix);
  redirect_config.targets[1] = redirectTarget("2001:db8::53", 5353);
  const auto written = redirect_config;
  FLAGS_redirect_lease_s = 0;
  ASSERT_TRUE(renew_redirect_lease(kRedirectFd));
  EXPECT_EQ(memcmp(&redirect_config, &written, sizeof(written)), 0);
  FLAGS_redirect_lease_s = 30;
  const auto before = static_cast<uint64_t>((monotonic_now() + 30s).count());
  ASSERT_TRUE(renew_redirect_lease(kRedirectFd));
  const auto after = static_cast<uint64_t>((monotonic_now() + 30s).count());
  EXPECT_GE(redirect_config.expires_ns, before);
  EXPECT_LE(redirect_config.expires_ns, after);
  redirect_config.expires_ns = written.expires_ns;
  EXPECT_EQ(memcmp(&redirect_config, &written, sizeof(written)), 0);
}

TEST(RedirectConfigTest, RedirectFlowsSize_256PerCpuFrom65536To262144) {
  EXPECT_EQ(redirect_flows_size(1), 65536);
  EXPECT_EQ(redirect_flows_size(256), 65536);
  EXPECT_EQ(redirect_flows_size(512), 131072);
  EXPECT_EQ(redirect_flows_size(1024), 262144);
  EXPECT_EQ(redirect_flows_size(8192), 262144);
}

TEST(RedirectConfigTest, ZoneContains_SuffixOrItsParent) {
  const auto suffix = wireName("example.net");
  EXPECT_TRUE(zone_contains(wireName("example.net"), suffix));
  EXPECT_TRUE(zone_contains(wireName("net"), suffix));
  EXPECT_FALSE(zone_contains(wireName("svc.example.net"), suffix));
  EXPECT_FALSE(zone_contains(wireName("example.org"), suffix));
  EXPECT_FALSE(zone_contains({}, suffix));
}

TEST(RedirectConfigTest, RedirectStalled_TenQueriesWithoutRestoredReplies) {
  const RedirectCounts before{100, 90, 0, 0, 0};
  EXPECT_TRUE(redirect_stalled(before, {110, 90, 3, 0, 0}));
  EXPECT_FALSE(redirect_stalled(before, {109, 90, 0, 0, 0}));
  EXPECT_FALSE(redirect_stalled(before, {200, 91, 0, 0, 0}));
  EXPECT_FALSE(redirect_stalled(before, before));
}

TEST(RedirectRouteTest, LocalOrOtherDeviceRefused_DeviceAccepted) {
  constexpr int kDevice = 2;
  const Redirect redirect{
      wireName("example.net"),
      {redirectTarget("::ffff:192.0.2.53", 53),
       redirectTarget("2001:db8::53", 5353)}};
  std::vector<std::pair<int, std::string>> lookups;
  const auto routeOf = [&lookups](const Route& route) {
    return [&lookups, route](int family, const std::string& address) {
      lookups.emplace_back(family, address);
      return route;
    };
  };
  EXPECT_NO_THROW(check_target_routes(
      redirect, kDevice, routeOf({kDevice, RTN_UNICAST, true, ""})));
  EXPECT_EQ(
      lookups,
      (std::vector<std::pair<int, std::string>>{
          {AF_INET, "192.0.2.53"}, {AF_INET6, "2001:db8::53"}}));
  for (const auto& route : std::vector<Route>{
           {kDevice, RTN_LOCAL, false, ""},
           {kDevice + 1, RTN_UNICAST, true, ""},
           {kDevice, RTN_UNICAST, false, "Failed to look up the route"}}) {
    SCOPED_TRACE(
        fmt::format("{} {} {}", route.ifindex, route.type, route.error));
    EXPECT_THROW(
        check_target_routes(redirect, kDevice, routeOf(route)),
        std::runtime_error);
  }
  try {
    check_target_routes(
        redirect, kDevice, routeOf({kDevice, RTN_BROADCAST, false, ""}));
    ADD_FAILURE() << "broadcast route accepted";
  } catch (const std::runtime_error& ex) {
    EXPECT_STREQ(
        ex.what(), "Not redirecting to 192.0.2.53:53: its route is broadcast");
  }
}
