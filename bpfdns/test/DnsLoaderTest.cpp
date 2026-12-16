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

struct LinkUpdate {
  int link_fd;
  int prog_fd;
  uint32_t flags;
  uint32_t old_prog_id;
};

// NOLINTBEGIN(facebook-avoid-non-const-global-variables)
std::map<DnsKey, dns_record> entries;
dns_config config{};
// The number of entries when config was last written
size_t entries_at_config_write = 0;
int update_error = 0;
int iterate_error = 0;
int delete_error = 0;
__u32 map_capacity = std::numeric_limits<__u32>::max();
bpf_link_info link_info{};
int prog_get_error = 0;
int link_update_error = 0;
// The programs of the fds that bpf_prog_get_fd_by_id returned
std::map<int, uint32_t> prog_ids;
std::vector<LinkUpdate> link_updates;
// NOLINTEND(facebook-avoid-non-const-global-variables)

DnsKey keyOf(const void* key) {
  DnsKey result{};
  memcpy(result.data(), key, result.size());
  return result;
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
  if (fd == kConfigFd) {
    config = *static_cast<const dns_config*>(value);
    entries_at_config_write = entries.size();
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
  EXPECT_EQ(fd, kConfigFd);
  memcpy(value, &config, sizeof(config));
  return 0;
}

extern "C" int
__wrap_bpf_map_get_next_key(int fd, const void* key, void* next) {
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
  if (fd == kLinkFd) {
    memcpy(info, &link_info, sizeof(link_info));
    return 0;
  }
  EXPECT_EQ(fd, 42);
  EXPECT_EQ(*info_len, sizeof(bpf_map_info));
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
    config = {};
    map_capacity = std::numeric_limits<__u32>::max();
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
    node_.prog_fd = 7;
    node_.prog_id = 2;
    node_.answering = true;
    FLAGS_migrate_pinned_links = true;
    FLAGS_cleanup_pinned_links = true;
    pin();
  }
  void TearDown() override {
    std::filesystem::remove_all(dir_);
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
        node_, "pod1", pin_, kLinkFd, std::chrono::steady_clock::now());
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
  link_info.prog_id = node_.prog_id;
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
  EXPECT_EQ(link_updates[0].prog_fd, node_.prog_fd);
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
