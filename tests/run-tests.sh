#!/usr/bin/env bash
# End-to-end tests for vers. External tools are replaced with fixtures, so no
# network traffic or real scanning is performed.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TESTS_DIR="$ROOT/tests"
FIX="$TESTS_DIR/fixtures"
TEST_ROOT="$(mktemp -d /tmp/vers-tests.XXXXXX)" || { echo "failed to create test root" >&2; exit 1; }
BIN="$TEST_ROOT/bin"
mkdir -p "$BIN"

# Build a fake tool directory. Symlink names select the tool in fake-tool.
for t in amass httpx wappy whatweb retire testssl.sh testssl nuclei nmap \
         wpscan droopescan cmsmap joomscan joomscan.pl curl; do
  ln -sf "$TESTS_DIR/fakebin/fake-tool" "$BIN/$t"
done
chmod +x "$TESTS_DIR/fakebin/fake-tool"
export PATH="$BIN:$PATH"
export VERS_FIXTURES="$FIX"

# shellcheck source=/dev/null
source "$ROOT/vers"

# Never run the real wafw00f or timeout wrapper during tests.
have_cmd() {
  case "$1" in
    timeout|wafw00f) return 1 ;;
  esac
  command -v "$1" >/dev/null 2>&1
}

PASS=0
FAIL=0
CURRENT=""

pass() { ((PASS++)) || true; printf '  ok   %s\n' "$*"; }
fail() { ((FAIL++)) || true; printf '  FAIL %s\n' "$*"; }

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then
    pass "$msg"
  else
    fail "$msg (expected [$expected], got [$actual])"
  fi
}

assert_true() {
  local msg="$1"; shift
  if "$@"; then pass "$msg"; else fail "$msg"; fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    pass "$msg"
  else
    fail "$msg (missing [$needle] in [$haystack])"
  fi
}

assert_jq_file() {
  local expr="$1" file="$2" msg="$3"
  if jq -e "$expr" "$file" >/dev/null 2>&1; then
    pass "$msg"
  else
    fail "$msg (jq: $expr on $file)"
  fi
}

assert_jq_jsonl() {
  local expr="$1" file="$2" msg="$3"
  if jq -s -e "$expr" "$file" >/dev/null 2>&1; then
    pass "$msg"
  else
    fail "$msg (jq -s: $expr on $file)"
  fi
}

reset_findings() {
  FINDINGS_CATEGORY=(); FINDINGS_VERSION=(); FINDINGS_SOURCES=()
  FINDINGS_STAGE=(); FINDINGS_VULN=(); FINDINGS_CONFLICT=()
  FINDINGS_CONFLICT_DETAIL=(); FINDINGS_CONFIDENCE=(); FINDINGS_RANGE=()
  FINDINGS_PRIMARY_SOURCE=(); FINDINGS_VERSION_CONFIDENCE=()
  FINDINGS_DETECTION_CONFIDENCE=(); FINDINGS_VENDOR=(); FINDINGS_PRODUCT=()
  FINDINGS_CPE_TYPE=(); FINDINGS_CPE_VENDOR=(); FINDINGS_CPE_PRODUCT=()
  FINDINGS_CPE23=(); FINDINGS_CPE_READY=(); FINDINGS_CPE_REASON=()
  FINDINGS_ECOSYSTEM=(); FINDINGS_PACKAGE=(); FINDINGS_CONFLICT_VERSIONS=()
  FINDINGS_VERSIONS_SEEN=(); FINDINGS_EVIDENCE_JSON=(); FINDINGS_VULN_COUNT=()
  FINDINGS_VULN_IDS=(); FINDINGS_VULN_DETAIL=()
  RETIRE_IMPORTED=0; CMSMAP_RAN=0; WAF_DETECTED=0; WAF_EVIDENCE=""
  STARTED_AT=""; FINISHED_AT=""; SHOW_UNRESOLVED=0
}

setup_env() {
  reset_findings
  TEST_TMP="$(mktemp -d "$TEST_ROOT/case.XXXXXX")" || { echo "failed to create test case dir" >&2; exit 1; }
  ARTIFACTS_DIR="$TEST_TMP/artifacts"
  mkdir -p "$ARTIFACTS_DIR"
  VERS_TMPDIR="$TEST_TMP"

  FINDINGS_TSV="$ARTIFACTS_DIR/findings.tsv"
  FINDINGS_JSONL="$ARTIFACTS_DIR/findings.jsonl"
  VULN_JSONL="$ARTIFACTS_DIR/vulnerabilities.jsonl"
  CVE_READY_FILE="$ARTIFACTS_DIR/cve-ready.json"
  OUTPUT_FILE=""
  printf '# category\ttechnology\tversion\tsource\tstage\tversion_type\tversion_confidence\tdetection_confidence\tcpe_ready\n' > "$FINDINGS_TSV"
  : > "$FINDINGS_JSONL"
  : > "$VULN_JSONL"

  HTTPX_JSON="$TEST_TMP/httpx.json"; : > "$HTTPX_JSON"
  HTTPX_HEADERS="$TEST_TMP/httpx.headers"; : > "$HTTPX_HEADERS"
  JS_DIR="$TEST_TMP/js"; mkdir -p "$JS_DIR"
  AMASS_RAW_FILE="$TEST_TMP/amass.txt"; : > "$AMASS_RAW_FILE"
  DISCOVERED_HOSTS_FILE="$TEST_TMP/subdomains.txt"; : > "$DISCOVERED_HOSTS_FILE"
  DISCOVERED_URLS_FILE="$TEST_TMP/urls.txt"; : > "$DISCOVERED_URLS_FILE"
  LIVE_URLS_FILE="$TEST_TMP/live-urls.txt"; printf 'https://example.com\n' > "$LIVE_URLS_FILE"
  WAPPY_JSONL="$TEST_TMP/wappy.jsonl"; : > "$WAPPY_JSONL"
  NUCLEI_JSONL="$TEST_TMP/nuclei.jsonl"; : > "$NUCLEI_JSONL"
  RETIRE_SCRIPTS_FILE="$TEST_TMP/retire-scripts.txt"; : > "$RETIRE_SCRIPTS_FILE"
  RETIRE_RESULTS_FILE="$TEST_TMP/retire-results.tsv"
  printf '# component\tversion\tvulnerabilities\tfile\tids\tseverity\n' > "$RETIRE_RESULTS_FILE"
  RETIRE_MAP_FILE="$TEST_TMP/retire-map.tsv"; : > "$RETIRE_MAP_FILE"
  RETIRE_JSON="$TEST_TMP/retire.json"; : > "$RETIRE_JSON"
  FINGERPRINTS_DB="$TEST_TMP/fingerprints.db"; : > "$FINGERPRINTS_DB"

  TARGET_URL="https://example.com"
  TARGET_HOST="example.com"
  TARGET_ORIGIN="https://example.com"
  TARGET_SCHEME="https"
  TARGET_PORT="443"
  MODE="standard"
  TIMEOUT_SECS=5
  DELAY_SECS=0
  NO_NMAP=0
  FORCE_NMAP=0
  SKIP_CMS=0
  CMS_ONLY=0
  FORCE_INTRUSIVE=0
  I_HAVE_PERMISSION=1
  WAPPY_MIN_CONFIDENCE=50
  RETIRE_MAX_SCRIPTS=10
}

banner() { CURRENT="$1"; printf '\n== %s ==\n' "$1"; }

# ---------------------------------------------------------------------------
banner "version helpers"
setup_env
assert_eq "Exact" "$(version_type_of 1.2.3)" "dotted version is Exact"
assert_eq "Exact" "$(version_type_of 1.2.3-rc1)" "prerelease version is Exact"
assert_eq "Major" "$(version_type_of 8)" "single component is Major"
assert_eq "Range" "$(version_type_of '7.50-7.59')" "hyphen range is Range"
assert_eq "Range" "$(version_type_of '7.50,7.59')" "comma range is Range"
assert_eq "Unknown" "$(version_type_of 'DENY')" "header value is Unknown"
assert_eq "1.2.3" "$(normalize_version 'v1.2.3')" "leading v stripped"
assert_eq "1.2.3" "$(normalize_version '1.2.3 (Ubuntu)')" "distro suffix stripped"
assert_eq "" "$(normalize_version 'DENY')" "DENY rejected as version"
assert_eq "" "$(normalize_version 'max-age=2592000')" "header assignment rejected"
assert_eq "jQuery" "$(normalize_tech 'jquery.min.js')" "asset suffix normalized"
assert_eq "jQuery UI" "$(normalize_tech 'jquery-ui')" "Retire.js name of jQuery UI"
assert_eq "jQuery Migrate" "$(normalize_tech 'jquery-migrate')" "Retire.js name of jQuery Migrate"
assert_eq "Bootstrap" "$(normalize_tech 'bootstrap.min.css')" "css asset normalized"
assert_eq "WP plugin akismet" "$(normalize_tech 'WP plugin akismet')" "plugin name preserved"
assert_true "HSTS is noise" is_noise_technology "HSTS"
assert_true "X-Frame-Options is noise" is_noise_technology "X-Frame-Options"
if is_noise_technology "AWS ELB"; then fail "AWS ELB must not be noise"; else pass "AWS ELB is a technology"; fi

# ---------------------------------------------------------------------------
banner "record_finding merge, confidence, conflicts"
setup_env
record_finding "Web Server" "nginx" "1.18" "httpx" "probing"
record_finding "Web Server" "Nginx" "1.18.0" "whatweb" "deep"
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]}" "more specific version wins"
assert_eq "Exact" "${FINDINGS_CONFIDENCE[Nginx]}" "version type is Exact"
assert_eq "1" "${FINDINGS_CPE_READY[Nginx]}" "exact version with CPE mapping is ready"
assert_eq "httpx, whatweb" "${FINDINGS_SOURCES[Nginx]}" "both sources retained"
record_finding "Web Server" "nginx" "1.18.0" "httpx" "probing"
assert_eq "httpx, whatweb" "${FINDINGS_SOURCES[Nginx]}" "duplicate source not repeated"

record_finding "Web Server" "Apache" "2.4.49" "nmap" "deep"
record_finding "Web Server" "Apache" "2.4.50" "whatweb" "deep"
assert_eq "1" "${FINDINGS_CONFLICT[Apache]}" "incompatible exact versions conflict"
assert_eq "0" "${FINDINGS_CPE_READY[Apache]}" "conflicting version is not CPE-ready"
assert_eq "2.4.49|2.4.50" "${FINDINGS_VERSIONS_SEEN[Apache]}" "all observed versions retained"
assert_eq "2.4.49|2.4.50" "${FINDINGS_CONFLICT_VERSIONS[Apache]}" "conflict versions recorded"
record_finding "Web Server" "Apache" "2.4.51" "whatweb" "deep"
assert_eq "2.4.49|2.4.50|2.4.51" "${FINDINGS_CONFLICT_VERSIONS[Apache]}" "conflict versions stay in sync"
assert_eq "1" "${FINDINGS_CONFLICT[Apache]}" "conflict remains explicit"

record_finding "Language / Runtime" "PHP" "8" "nmap" "deep"
record_finding "Language / Runtime" "PHP" "8.1.2" "httpx" "probing"
assert_eq "8.1.2" "${FINDINGS_VERSION[PHP]}" "major version refined to exact"
assert_eq "0" "${FINDINGS_CONFLICT[PHP]:-0}" "compatible major is not a conflict"
assert_eq "1" "${FINDINGS_CPE_READY[PHP]}" "compatible exact version is CPE-ready"

record_finding "CMS" "WordPress" "6.0-6.4" "droopescan" "deep" "Range"
record_finding "CMS" "WordPress" "6.4.2" "wpscan" "deep"
assert_eq "6.4.2" "${FINDINGS_VERSION[WordPress]}" "exact version inside range wins"
assert_eq "0" "${FINDINGS_CONFLICT[WordPress]:-0}" "version inside range is not a conflict"

setup_env
record_finding "CMS" "WordPress" "6.4.2" "wpscan" "deep" "Exact" "" "" "" "" "low"
assert_eq "low" "${FINDINGS_VERSION_CONFIDENCE[WordPress]}" "low version confidence override applied"
assert_eq "0" "${FINDINGS_CPE_READY[WordPress]}" "low-confidence version is not CPE-ready"

setup_env
record_finding "Technology" "HSTS" "" "wappy" "probing"
assert_eq "" "${FINDINGS_VERSION[HSTS]:-}" "noise technology filtered"
record_finding "Web Server" "IIS" "DENY" "whatweb" "probing"
assert_eq "Unknown" "${FINDINGS_VERSION[IIS]}" "invalid version becomes Unknown"
assert_eq "0" "${FINDINGS_CPE_READY[IIS]}" "unknown version is not CPE-ready"

# ---------------------------------------------------------------------------
banner "httpx fixture"
setup_env
cp "$FIX/httpx.jsonl" "$HTTPX_JSON"
stage_probing_httpx >/dev/null 2>&1
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]}" "httpx Server header parsed"
assert_eq "8.1.2" "${FINDINGS_VERSION[PHP]}" "httpx technology string parsed"
assert_eq "3.6.0" "${FINDINGS_VERSION[jQuery]}" "httpx jQuery parsed"
assert_eq "1" "${FINDINGS_CPE_READY[Nginx]}" "httpx exact version CPE-ready"
assert_contains "$(cat "$LIVE_URLS_FILE")" "https://example.com" "httpx live URL stored"

# ---------------------------------------------------------------------------
banner "wappy fixture"
setup_env
stage_probing_wappy >/dev/null 2>&1
assert_eq "3.6.0" "${FINDINGS_VERSION[jQuery]}" "wappy version parsed"
assert_eq "1.3" "${FINDINGS_VERSION[TLS]}" "wappy TLS version parsed"
assert_eq "Unknown" "${FINDINGS_VERSION[Cloudflare]}" "wappy server token has no version"
assert_eq "Unknown" "${FINDINGS_VERSION[Tailwind CSS]}" "wappy name-only technology retained"
assert_eq "" "${FINDINGS_VERSION[HSTS]:-}" "wappy HSTS header filtered"

# ---------------------------------------------------------------------------
banner "whatweb fixture"
setup_env
stage_probing_whatweb >/dev/null 2>&1
assert_eq "6.4.2" "${FINDINGS_VERSION[WordPress]}" "whatweb WordPress version parsed"
assert_eq "3.6.0" "${FINDINGS_VERSION[jQuery]}" "whatweb jQuery version parsed"
assert_eq "8.1.2" "${FINDINGS_VERSION[PHP]}" "whatweb X-Powered-By banner parsed"
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]}" "whatweb HTTPServer banner parsed"
assert_eq "" "${FINDINGS_VERSION[HSTS]:-}" "whatweb HSTS filtered"

# ---------------------------------------------------------------------------
banner "retire fixture"
setup_env
stage_probing_retire >/dev/null 2>&1
assert_eq "3.3.3" "${FINDINGS_VERSION[DOMPurify]}" "retire component version parsed"
assert_eq "20.3.27" "${FINDINGS_VERSION[@angular/core]}" "retire scoped package parsed"
assert_eq "2" "${FINDINGS_VULN_COUNT[DOMPurify]:-0}" "retire vulnerability count retained"
assert_eq "1" "${FINDINGS_VULN[DOMPurify]:-0}" "retire marks technology vulnerable"
assert_jq_jsonl 'length == 2' "$VULN_JSONL" "vulnerability records are separate"
assert_jq_jsonl '.[] | select(.technology == "DOMPurify") | .vulnerability_ids | index("CVE-2024-45801") != null' "$VULN_JSONL" "retire CVE id retained"
assert_jq_jsonl '.[] | select(.technology == "@angular/core") | .vulnerability_ids | index("GHSA-test-only-0001") != null' "$VULN_JSONL" "retire GitHub advisory id retained"
assert_eq "9.13.1" "$(jq -rs 'map(select(.version == "9.13.1"))[0].version' "$FINDINGS_JSONL" 2>/dev/null)" "library without known vulnerabilities keeps its version"

# ---------------------------------------------------------------------------
banner "testssl fixture"
setup_env
stage_probe_testssl >/dev/null 2>&1
assert_eq "1.1.1k" "${FINDINGS_VERSION[OpenSSL]}" "testssl OpenSSL parsed"
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]}" "testssl HTTP_server parsed"
assert_eq "2.4.49" "${FINDINGS_VERSION[Apache]}" "testssl banner parsed"

# ---------------------------------------------------------------------------
banner "nuclei fixture"
setup_env
stage_deep_nuclei >/dev/null 2>&1
assert_eq "Unknown" "${FINDINGS_VERSION[WordPress]}" "nuclei tech-detect is name-only"
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]}" "nuclei nginx-version parsed"
assert_eq "8.1.2" "${FINDINGS_VERSION[PHP]}" "nuclei php-detect parsed"
assert_eq "4.2.0" "${FINDINGS_VERSION[Joomla]}" "nuclei metatag-cms parsed"
assert_eq "" "${FINDINGS_VERSION[Apache]:-}" "nuclei CVE template is not a technology"
assert_eq "" "${FINDINGS_VERSION[CVE-2024-9999]:-}" "nuclei CVE matcher is not a technology"

# ---------------------------------------------------------------------------
banner "nmap fixture"
setup_env
stage_deep_nmap >/dev/null 2>&1
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]}" "nmap service version parsed"
assert_eq "2.4.49" "${FINDINGS_VERSION[Apache]}" "nmap http-server-header parsed"

# ---------------------------------------------------------------------------
banner "nmap flags"
setup_env
FORCE_NMAP=1
NO_NMAP=0
MODE=deep
TARGET_PORT=8443
export VERS_FAKE_ARGLOG="$TEST_TMP/args.log"
stage_deep_nmap >/dev/null 2>&1
unset VERS_FAKE_ARGLOG
nmap_args="$(grep '^nmap' "$TEST_TMP/args.log" 2>/dev/null | head -n1 || true)"
assert_contains "$nmap_args" "-Pn" "nmap disables host discovery with -Pn"
assert_contains "$nmap_args" "8443" "nmap includes the explicit target port"
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]}" "nmap still parses its fixture"

# ---------------------------------------------------------------------------
banner "operational isolation"
setup_env
sentinel="$TEST_ROOT/tmp-sentinel"
mkdir -p "$sentinel"
(
  TMPDIR="$sentinel"
  ARTIFACTS_DIR="$TEST_ROOT/ws-artifacts"
  TARGET_HOST="example.com"
  OUTPUT_FILE=""
  setup_workspace >/dev/null 2>&1
  [[ "$TMPDIR" == "$sentinel" ]] || exit 1
  [[ -n "$VERS_TMPDIR" && "$VERS_TMPDIR" != "$TMPDIR" && -d "$VERS_TMPDIR" ]] || exit 2
)
assert_eq "0" "$?" "setup_workspace preserves TMPDIR and uses VERS_TMPDIR"

(
  MODE=passive
  have_cmd() { case "$1" in httpx) return 1 ;; *) return 0 ;; esac; }
  check_dependencies >/dev/null 2>&1
)
assert_eq "0" "$?" "passive mode does not require httpx"

(
  MODE=standard
  have_cmd() { case "$1" in httpx) return 1 ;; *) return 0 ;; esac; }
  check_dependencies >/dev/null 2>&1
)
assert_eq "1" "$?" "standard mode still requires httpx"

# ---------------------------------------------------------------------------
banner "wpscan fixture"
setup_env
stage_cms_wpscan >/dev/null 2>&1
assert_eq "6.4.2" "${FINDINGS_VERSION[WordPress]}" "wpscan core version parsed"
assert_eq "4.1.2" "${FINDINGS_VERSION[WP plugin akismet]}" "wpscan plugin version parsed"
assert_eq "1.0" "${FINDINGS_VERSION[WP theme twentytwenty]}" "wpscan theme version parsed"
assert_eq "1" "${FINDINGS_VULN[WP plugin akismet]:-0}" "wpscan plugin marked vulnerable"
assert_jq_jsonl '.[] | select(.technology == "WP plugin akismet") | .vulnerability_ids | index("CVE-2024-0001") != null' "$VULN_JSONL" "wpscan CVE id retained"

# ---------------------------------------------------------------------------
banner "droopescan fixture"
setup_env
stage_cms_droopescan drupal >/dev/null 2>&1
assert_eq "9.5.0-9.5.11" "${FINDINGS_VERSION[Drupal]}" "droopescan range parsed"
assert_eq "Range" "${FINDINGS_CONFIDENCE[Drupal]}" "droopescan version type is Range"
assert_eq "0" "${FINDINGS_CPE_READY[Drupal]}" "range is not CPE-ready"

# ---------------------------------------------------------------------------
banner "cmsmap fixture"
setup_env
stage_cms_cmsmap >/dev/null 2>&1
assert_eq "6.4.2" "${FINDINGS_VERSION[WordPress]}" "cmsmap version parsed"
assert_eq "4.1.2" "${FINDINGS_VERSION[WP plugin akismet]}" "cmsmap plugin version parsed"
assert_eq "" "${FINDINGS_VERSION[Akismet]:-}" "cmsmap plugin name is normalized for dedup"
assert_eq "1" "${FINDINGS_VULN[WordPress]:-0}" "cmsmap outdated marker retained"
assert_eq "1" "${FINDINGS_VULN[WP plugin akismet]:-0}" "cmsmap plugin outdated marker retained"

# ---------------------------------------------------------------------------
banner "joomscan fixture"
setup_env
stage_cms_joomscan >/dev/null 2>&1
assert_eq "4.2.0" "${FINDINGS_VERSION[Joomla]}" "joomscan version parsed"
assert_eq "4.2.0" "${FINDINGS_VERSION[Joomla Com_content]}" "joomscan component parsed"

# ---------------------------------------------------------------------------
banner "fingerprints fixture"
setup_env
content='wordpress-6.4.2'
hash="$(printf '%s' "$content" | sha256sum | awk '{print $1}')"
printf 'sha256 %s /version.txt WordPress 6.4.2\n' "$hash" > "$FINGERPRINTS_DB"
stage_deep_fingerprints >/dev/null 2>&1
assert_eq "6.4.2" "${FINDINGS_VERSION[WordPress]}" "asset hash version parsed"
assert_eq "1" "${FINDINGS_CPE_READY[WordPress]}" "hash match is CPE-ready"

# ---------------------------------------------------------------------------
banner "fallback fixture"
setup_env
_extract_versions_from_errors "$FIX/fallback.txt"
assert_eq "2.4.49" "${FINDINGS_VERSION[Apache]}" "fallback Apache header parsed"
assert_eq "8.1.2" "${FINDINGS_VERSION[PHP]}" "fallback PHP header parsed"
assert_eq "1.1.1k" "${FINDINGS_VERSION[OpenSSL]}" "fallback OpenSSL body parsed"
assert_eq "9.0.65" "${FINDINGS_VERSION[Tomcat]}" "fallback Tomcat body parsed"
assert_eq "4.18.2" "${FINDINGS_VERSION[Express]}" "fallback Express body parsed"

# ---------------------------------------------------------------------------
banner "amass/CT fixture"
setup_env
stage_passive_amass >/dev/null 2>&1
assert_eq "Unknown" "${FINDINGS_VERSION[Cloudflare]}" "CT issuer Cloudflare retained"
assert_eq "Unknown" "${FINDINGS_VERSION[Apache]}" "CT leaked software retained as name-only"
assert_contains "$(cat "$DISCOVERED_HOSTS_FILE")" "sub.example.com" "CT subdomain stored"

# ---------------------------------------------------------------------------
banner "malformed tool output"
setup_env
cp "$FIX/malformed/httpx-bad.jsonl" "$HTTPX_JSON"
export VERS_FAKE_SKIP_WRITE=1
stage_probing_httpx >/dev/null 2>&1
unset VERS_FAKE_SKIP_WRITE
assert_eq "0" "${#FINDINGS_VERSION[@]}" "malformed httpx output creates no findings"
setup_env
cp "$FIX/malformed/empty.txt" "$WAPPY_JSONL"
export VERS_FAKE_SKIP_WRITE=1
stage_probing_wappy >/dev/null 2>&1
unset VERS_FAKE_SKIP_WRITE
assert_eq "0" "${#FINDINGS_VERSION[@]}" "empty wappy output creates no findings"
setup_env
cp "$FIX/malformed/empty.txt" "$NUCLEI_JSONL"
import_nuclei_results >/dev/null 2>&1
assert_eq "0" "${#FINDINGS_VERSION[@]}" "empty nuclei output creates no findings"

# ---------------------------------------------------------------------------
banner "export schema and CVE readiness"
setup_env
record_finding "Web Server" "nginx" "1.18.0" "httpx" "probing"
record_finding "Web Server" "Apache" "2.4.49" "nmap" "deep"
record_finding "Web Server" "Apache" "2.4.50" "whatweb" "deep"
record_finding "JavaScript" "React" "" "wappy" "probing"
record_finding "Language / Runtime" "PHP" "8" "nmap" "deep"
record_finding "CMS" "WordPress" "6.4.2" "wpscan" "deep" "Exact" "" "" "" "" "low"
record_finding "JavaScript" "jQuery" "3.6.0" "retire" "probing"
mark_vulnerable "jQuery" "retire" 1 "CVE-2020-11022" "https://example.com/a.js" "severity=medium"
OUTPUT_FILE="$TEST_TMP/out.json"
if export_results >/dev/null 2>&1; then
  pass "export_results succeeds"
else
  fail "export_results succeeds"
fi

assert_jq_file '.schema_version == "1.0"' "$OUTPUT_FILE" "export schema version"
assert_jq_file '.technologies | length == 6' "$OUTPUT_FILE" "all technologies exported"
assert_jq_file '.summary.exact_versions == 4' "$OUTPUT_FILE" "exact count"
assert_jq_file '.summary.major_versions == 1' "$OUTPUT_FILE" "major count"
assert_jq_file '.summary.unknown_versions == 1' "$OUTPUT_FILE" "unknown count"
assert_jq_file '.summary.conflicts == 1' "$OUTPUT_FILE" "conflict count"
assert_jq_file '.summary.vulnerable == 1' "$OUTPUT_FILE" "vulnerable count"
assert_jq_file '.summary.cve_ready == 2' "$OUTPUT_FILE" "cve-ready count"
assert_jq_file '.cve_ready | length == 2' "$OUTPUT_FILE" "cve_ready array populated"
assert_jq_file '.vulnerabilities | length == 1' "$OUTPUT_FILE" "vulnerabilities separate from technologies"
assert_jq_file '.technologies[] | select(.technology == "React") | .has_version == false and .cpe.ready == false' "$OUTPUT_FILE" "unknown technology not CVE-ready"
assert_jq_file '.technologies[] | select(.technology == "Apache") | .conflict == true and .cpe.ready == false' "$OUTPUT_FILE" "conflict blocks CVE readiness"
assert_jq_file '.technologies[] | select(.technology == "WordPress") | .version_type == "Exact" and .version_confidence == "low" and .cpe.ready == false' "$OUTPUT_FILE" "low confidence blocks CVE readiness"
assert_jq_file '.technologies[] | select(.technology == "PHP") | .version_type == "Major" and .cpe.ready == false' "$OUTPUT_FILE" "major version not CVE-ready"
assert_jq_file '.count == 2 and ([.technologies[].technology] | index("Nginx") != null) and ([.technologies[].technology] | index("jQuery") != null)' "$CVE_READY_FILE" "cve-ready file contains only ready technologies"
assert_jq_file '([.technologies[].technology] | index("Apache") == null)' "$CVE_READY_FILE" "conflicted technology excluded from cve-ready file"
assert_jq_file '.schema_version == "1.0" and (.count == (.technologies | length))' "$CVE_READY_FILE" "cve-ready schema metadata"

# Every exported technology must carry the normalized, evidence-backed shape.
assert_jq_file '.technologies | length > 0 and all(
  has("technology") and has("version") and has("version_type") and
  has("version_confidence") and has("detection_confidence") and
  has("sources") and has("evidence") and has("cpe") and has("conflict")
)' "$OUTPUT_FILE" "technology schema fields present"
assert_jq_file '.technologies | all(.version_confidence | IN("high","medium","low","none"))' "$OUTPUT_FILE" "version confidence vocabulary"
assert_jq_file '.technologies | all(.version_type | IN("Exact","Major","Range","Unknown"))' "$OUTPUT_FILE" "version type vocabulary"
assert_jq_file '.technologies | all(.cpe.ready == false or (.version_type == "Exact" and (.conflict | not)))' "$OUTPUT_FILE" "ready implies exact and conflict-free"
assert_jq_jsonl 'length > 0 and all(has("schema_version") and has("technology") and has("version_type") and has("source") and has("evidence"))' "$FINDINGS_JSONL" "findings.jsonl events are schema-valid"
assert_jq_jsonl 'length > 0 and all(has("technology") and has("vulnerability_ids"))' "$VULN_JSONL" "vulnerability events are schema-valid"

# ---------------------------------------------------------------------------
banner "export failure propagation"
setup_env
record_finding "Web Server" "nginx" "1.18.0" "httpx" "probing"
OUTPUT_FILE="/proc/vers-test/out.json"
if export_results >/dev/null 2>&1; then
  fail "unwritable output path returns failure"
else
  pass "unwritable output path returns failure"
fi

setup_env
record_finding "Web Server" "nginx" "1.18.0" "httpx" "probing"
printf 'this is not json\n' > "$VULN_JSONL"
OUTPUT_FILE="$TEST_TMP/out.json"
if export_results >/dev/null 2>&1; then
  fail "malformed vulnerability JSON returns failure"
else
  pass "malformed vulnerability JSON returns failure"
fi

# ---------------------------------------------------------------------------
# Regressions found by running Vers against real scanners (2026-12-21).
banner "real-scanner regressions"

setup_env
cp "$FIX/nuclei-waf.jsonl" "$NUCLEI_JSONL"
import_nuclei_results >/dev/null 2>&1
assert_eq "" "${FINDINGS_VERSION[Nginxgeneric]:-}" "nuclei waf-detect matcher is not a technology"
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]}" "nuclei version template still parsed next to waf-detect"

setup_env
record_finding "Web Server" "nginx" "" "httpx" "probing"
export VERS_FAKE_STDIN_LOG="$TEST_TMP/stdin.log"
printf 'stdin left open by the caller\n' | stage_deep_nuclei >/dev/null 2>&1
unset VERS_FAKE_STDIN_LOG
assert_eq "other" "$(sort -u "$TEST_TMP/stdin.log")" "nuclei never inherits a piped stdin"

setup_env
record_finding "JavaScript" "jquery" "1.8.3" "retire" "probing"
mark_vulnerable "jquery" "retire" 7 "CVE-2015-9251,CVE-2019-11358" "https://example.com/a.js"
mark_vulnerable "jquery" "retire" 7 "CVE-2015-9251,CVE-2019-11358" "https://example.com/b.js"
assert_eq "7" "${FINDINGS_VULN_COUNT[jQuery]}" "same advisories from two files are not double-counted"
assert_eq "CVE-2015-9251,CVE-2019-11358" "${FINDINGS_VULN_IDS[jQuery]}" "vulnerability ids are de-duplicated"

setup_env
export VERS_FAKE_WPSCAN_FIXTURE="wpscan-aborted.json"
stage_cms_wpscan >/dev/null 2>&1
unset VERS_FAKE_WPSCAN_FIXTURE
assert_eq "" "${FINDINGS_VERSION[WordPress]:-}" "aborted WPScan run records nothing"

setup_env
export VERS_FAKE_ARGLOG="$TEST_TMP/args.log"
stage_cms_wpscan >/dev/null 2>&1
WAF_DETECTED=1
stage_cms_wpscan >/dev/null 2>&1
unset VERS_FAKE_ARGLOG
wp_open="$(grep '^wpscan' "$TEST_TMP/args.log" | sed -n 1p)"
wp_waf="$(grep '^wpscan' "$TEST_TMP/args.log" | sed -n 2p)"
assert_contains "$wp_open" "--enumerate p,t" "WPScan enumerates plugins/themes without needing a token"
assert_true "WPScan never enumerates users or vulnerable-only lists" \
  bash -c '[[ "$1" != *u1* && "$1" != *vp* && "$1" != *vt* ]]' _ "$wp_open"
assert_contains "$wp_waf" "--enumerate t --detection-mode passive" "WPScan is passive when a WAF is detected"

setup_env
export VERS_FAKE_FEED='<rss><channel><generator>https://wordpress.org/?v=5.8.1</generator></channel></rss>'
_cms_lightweight_confirm '<html><body>no generator here</body></html>' >/dev/null 2>&1
unset VERS_FAKE_FEED
assert_jq_jsonl 'any(.[]; .technology == "WordPress" and .evidence.type == "rss_generator" and .version == "5.8.1")' \
  "$FINDINGS_JSONL" "lowercase wordpress.org feed generator is recognised"

setup_env
_cms_lightweight_confirm "<link href='/wp-content/themes/x/style.css?ver=1.4'><script src='/wp-includes/js/wp-embed.min.js?ver=5.8.1'></script><script src='/wp-includes/js/jquery/jquery.min.js?ver=3.6.0'></script>" >/dev/null 2>&1
assert_eq "" "${FINDINGS_VERSION[Style]:-}" "style.css?ver= is not a JavaScript library"
assert_eq "" "${FINDINGS_VERSION[Wp-embed]:-}${FINDINGS_VERSION[Wp-embed.min]:-}" "wp-embed?ver= is not a JavaScript library"
assert_eq "3.6.0" "${FINDINGS_VERSION[jQuery]}" "known library ?ver= is still used"

setup_env
TARGET_HOST="127.0.0.1"
export VERS_FAKE_ARGLOG="$TEST_TMP/passive.log"; : > "$VERS_FAKE_ARGLOG"
stage_passive_amass >/dev/null 2>&1
unset VERS_FAKE_ARGLOG
assert_eq "" "$(cat "$TEST_TMP/passive.log")" "no amass/crt.sh lookup for an IP target"

# ---------------------------------------------------------------------------
# Redirects never widen the scan to another host
# ---------------------------------------------------------------------------
assert_eq "example.com" "$(url_host 'https://user:pw@Example.COM:8443/a?b#c')" "url_host strips everything but the host"
assert_eq "example.com" "$(url_host 'http://example.com')" "url_host without a port"

setup_env
export VERS_FAKE_REDIRECTS="https://example.com=https://other.example.net/"
export VERS_FAKE_ARGLOG="$TEST_TMP/redirect.log"; : > "$VERS_FAKE_ARGLOG"
assert_eq "" "$(fetch_page https://example.com)" "a page behind an off-host redirect is not fetched"
check_redirect_scope 2>"$TEST_TMP/redirect.err"
assert_eq "https://other.example.net/" "$OFFHOST_REDIRECT" "off-host redirect is recorded"
assert_contains "$(cat "$TEST_TMP/redirect.err")" "Not followed" "off-host redirect is reported to the user"
stage_probing_wappy >/dev/null 2>&1
_whatweb_run 1 "whatweb" "probing" >/dev/null 2>&1
record_finding "CMS" "Moodle" "" "httpx" "probing" >/dev/null 2>&1   # nuclei runs only for unresolved versions
stage_deep_nuclei >/dev/null 2>&1
detect_waf >/dev/null 2>&1
stage_probing_retire >/dev/null 2>&1
assert_true "no tool is given the other host" \
  bash -c '! grep -q other.example.net "$1"' _ "$VERS_FAKE_ARGLOG"
assert_true "Wappy, which always follows redirects, is skipped" \
  bash -c '! grep -q ^wappy "$1"' _ "$VERS_FAKE_ARGLOG"
assert_contains "$(grep ^whatweb "$VERS_FAKE_ARGLOG")" "--follow-redirect=same-site" "WhatWeb stays on the host"
assert_contains "$(grep ^nuclei "$VERS_FAKE_ARGLOG")" " -fhr " "nuclei stays on the host"
unset VERS_FAKE_REDIRECTS VERS_FAKE_ARGLOG
OFFHOST_REDIRECT=""

setup_env
export VERS_FAKE_REDIRECTS="http://example.com=https://example.com/ https://example.com/=https://EXAMPLE.com/home"
assert_contains "$(fetch_page http://example.com)" "WordPress 6.4.2" "redirects on the same host are followed"
TARGET_URL="http://example.com"; check_redirect_scope 2>/dev/null
assert_eq "" "$OFFHOST_REDIRECT" "http to https on the same host is in scope"
export VERS_FAKE_REDIRECTS="https://example.com/a=https://example.com/a"
assert_eq "" "$(fetch_page https://example.com/a)" "a redirect loop ends"
unset VERS_FAKE_REDIRECTS

# ---------------------------------------------------------------------------
# Second review (2026-12-24): versions that belong to something else, lost
# versions of distribution builds, and scripts that were never fetched
# ---------------------------------------------------------------------------
banner "banner versions"
assert_eq "2.4.49" "$(banner_version 'Apache/2.4.49 (Ubuntu) PHP/8.1.2')" "version of the leading product"
assert_eq "9.4.11" "$(banner_version 'Jetty(9.4.11.v20180605)')" "version in parentheses directly after the name"
assert_eq "" "$(banner_version 'Apache (Ubuntu) PHP/8.1.2')" "a hidden Apache version is not taken from PHP"
assert_eq "" "$(banner_version 'Apache mod_fcgid/2.3.9')" "a hidden Apache version is not taken from a module"
assert_eq "" "$(banner_version 'nginx (Ubuntu 18.04)')" "an OS release is not the nginx version"

setup_env
printf '%s\n' '{"url":"https://example.com","webserver":"Apache (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16"}' > "$HTTPX_JSON"
export VERS_FAKE_SKIP_WRITE=1
stage_probing_httpx >/dev/null 2>&1
unset VERS_FAKE_SKIP_WRITE
assert_eq "Unknown" "${FINDINGS_VERSION[Apache]:-}" "httpx: hidden server version stays Unknown"
setup_env
printf '80/tcp open  http    Apache httpd (PHP 5.4.16)\n443/tcp open  https   nginx 1.18.0 (Ubuntu)\n' > "$VERS_TMPDIR/nmap.txt"
record_finding "Web Server" "Apache" "" "httpx" "probing" >/dev/null 2>&1
confirm_nmap() { return 0; }
NO_NMAP=0 MODE="standard" VERS_FAKE_SKIP_WRITE=1
export VERS_FAKE_SKIP_WRITE
stage_deep_nmap >/dev/null 2>&1
unset VERS_FAKE_SKIP_WRITE
assert_eq "Unknown" "${FINDINGS_VERSION[Apache]:-}" "nmap: PHP version is not Apache's"
assert_eq "1.18.0" "${FINDINGS_VERSION[Nginx]:-}" "nmap: version directly after the name is read"

banner "distribution builds"
for pair in 1.0.2k-fips=1.0.2k 0.9.8e-fips-rhel5=0.9.8e 7.4.33-1+deb11u5=7.4.33 5.6.40-0+deb8u12=5.6.40 \
            7.4.16-1+ubuntu20.04.1+deb.sury.org+1=7.4.16 '7.2.34-8+0~20201103.52+debian10~1.gbp=7.2.34' \
            2.4.6-97.el7=2.4.6 9.5.0-rc1=9.5.0-rc1 8.0.0-dev=8.0.0-dev; do
  assert_eq "${pair#*=}" "$(normalize_version "${pair%%=*}")" "upstream version of ${pair%%=*}"
done
setup_env
record_banner_pairs "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16" "whatweb" "probing" >/dev/null 2>&1
assert_eq "1" "${FINDINGS_CPE_READY[OpenSSL]:-0}" "OpenSSL on CentOS 7 is CPE-ready"
assert_contains "${FINDINGS_EVIDENCE_JSON[OpenSSL]}" "CentOS" "the distribution stays visible in the evidence"

setup_env
record_finding "Language / Runtime" "PHP" "7.4.33-1+deb11u5" "whatweb" "probing" >/dev/null 2>&1
record_banner_pairs "PHP/7.4.33-1+deb11u5" "whatweb" "probing" >/dev/null 2>&1
assert_eq "0" "${FINDINGS_CONFLICT[PHP]:-0}" "one Debian version read in two ways is not a conflict"

banner "script discovery"
assert_eq "http://h:81/app/js/a.js" "$(resolve_url 'http://h:81/app/index.html?x=/y' 'js/a.js')" "relative to the page's folder"
assert_eq "http://h:81/js/a.js" "$(resolve_url 'http://h:81' 'js/a.js')" "relative to a bare host"
assert_eq "https://h/js/a.js" "$(resolve_url 'https://h/app/' '/js/a.js')" "relative to the root of the page's host"
assert_eq "https://cdn/x.js" "$(resolve_url 'https://h/app/' '//cdn/x.js')" "scheme-relative"
assert_eq "/a.js /b.js /c.js?x=1&y=2" \
  "$(page_scripts '<script src=/a.js></script><SCRIPT defer
     SRC="/b.js"></SCRIPT><script data-src="/no.js"></script><script src='"'/c.js?x=1&amp;y=2'"'>' | paste -sd' ' -)" \
  "unquoted, upper-case, multi-line and escaped src"

# ---------------------------------------------------------------------------
# Library versions in pages, scripts and styles (library-signatures.tsv)
# ---------------------------------------------------------------------------
banner "library signatures"
assert_eq "http://h/js/jquery-3.7.1.min.js http://h/ui.js" \
  "$(inline_script_urls "<script>var require = {paths: {jquery: 'http:\/\/h\/js\/jquery-3.7.1.min', ui: \"/ui.js\", x: 'http://other/x.min', t: '/not a script'}}</script>" http://h/ | paste -sd' ' -)" \
  "scripts named in a module loader's settings, on the same host only"
assert_eq "/a.css /b.css?x=1&y=2" \
  "$(page_stylesheets '<link rel="icon" href="/i.png"><link rel=stylesheet href=/a.css><LINK
     HREF="/b.css?x=1&amp;y=2" REL="stylesheet">' | paste -sd' ' -)" "stylesheets, not other links"
setup_env
library="$TEST_TMP/library"
library_version() {  # <page|js|css> <text> <technology>
  reset_findings
  printf '%s\n' "$2" > "$library"
  match_library_signatures "$1" "$library" "http://h/" >/dev/null 2>&1
  printf '%s' "${FINDINGS_VERSION[$3]:-none}"
}
assert_eq "2.3.7" "$(library_version js ' * @license RequireJS 2.3.7 Copyright jQuery Foundation' RequireJS)" "RequireJS"
assert_eq "3.15.0" "$(library_version js '(i[r]=n)})("versions",[]).push({version:"3.15.0",mode:"global"})' core-js)" "core-js"
assert_eq "3.18.1" "$(library_version page '"base":"http://h/lib/yuilib/3.18.1/","2in3":"/yuilib/2in3/2.9.0/build/"' YUI)" "YUI, not its bundled version 2"
assert_eq "3.2.2" "$(library_version page 'https://cdn.jsdelivr.net/npm/mathjax@3.2.2/es5/tex-mml-chtml.js' MathJax)" "MathJax"
assert_eq "5.3.3" "$(library_version css '* Bootstrap  v5.3.3 (https://getbootstrap.com/)' Bootstrap)" "Bootstrap"
assert_eq "6.7.2" "$(library_version css '* Font Awesome Free 6.7.2 by @fontawesome' 'Font Awesome')" "Font Awesome"
sed 's/$/\r/' "$LIBRARY_SIGNATURES_DB" > "$TEST_TMP/crlf.tsv"
assert_eq "2.3.7" "$(LIBRARY_SIGNATURES_DB="$TEST_TMP/crlf.tsv"; library_version js '@license RequireJS 2.3.7 Copyright' RequireJS)" "signatures with Windows line endings"
assert_eq "18.3.1" "$(library_version js 'bundleType:0,version:"18.3.1",rendererPackageName:"react-dom"},r0={version:fr.version,rendererPackageName:fr.x' React)" "React in a bundle"
assert_eq "7.18.8" "$(library_version js 'try{window.__reactRouterVersion="7.18.8"}catch{}' 'React Router')" "React Router 7"
assert_eq "6 Major" "$(library_version js 'x],ew="6";try{window.__reactRouterVersion=ew}catch{}' 'React Router') $(library_version js 'x],ew="6";try{window.__reactRouterVersion=ew}catch{}' 'React Router' >/dev/null; printf '%s' "${FINDINGS_CONFIDENCE[React Router]:-}")" "React Router 6 gives only its major version"
assert_eq "1.3.26" "$(library_version js 'var h$="1.3.26";a.h$="2.0.0";function w(){window.lenisVersion=h$,1}' Lenis)" "version kept in a minified variable"
assert_eq "Unknown" "$(library_version js 'var h="1.3.26";function a(){let h="9.9.9"}window.lenisVersion=h,1' Lenis)" "a variable with two values gives no version"
assert_eq "4.3.5" "$(library_version css '/*! tailwindcss v4.3.5 | MIT License */ *{--tw-translate-x:0}' 'Tailwind CSS')" "Tailwind CSS banner"
assert_eq "Unknown" "$(library_version css '*{--tw-ring-offset-shadow:0 0 #0000}' 'Tailwind CSS')" "Tailwind CSS without a banner"
assert_eq "Unknown" "$(library_version css ':root{--popover-foreground:0 0% 0%}' shadcn/ui)" "shadcn/ui"
assert_eq "none" "$(library_version js '"Built with framer motion, Lucide, Lenis and React Router 6.1.0; pay with paypal.com"' 'React Router')" "a mention of a bundled library is not a signature"
assert_eq "/a.js /b.js /c.js" "$(page_scripts '<link rel="icon" href="/i.png"><script src="/a.js"></script><link rel="modulepreload" crossorigin href="/b.js"><link href=/c.js rel=modulepreload>' | paste -sd' ' -)" "scripts that a page preloads"
assert_eq "none" "$(library_version css 'Works with Bootstrap v5.3.3' Bootstrap)" "a mention is not a signature"

# ---------------------------------------------------------------------------
# Names from the technology list and NVD, browser stage, version pages
# ---------------------------------------------------------------------------
banner "technology names, browser and version pages"
setup_env
BROWSER_FINGERPRINTS="$TEST_TMP/list.json"
printf '{"apps":{"Chart.js":{},"Gitea":{},"Nextcloud":{},"ownCloud":{},"A-B":{},"AB":{}}}' > "$BROWSER_FINGERPRINTS"
PRODUCT_NAMES_DB="$TEST_TMP/names.tsv"
printf '# comment\r\nGitea\tgitea\tgitea\r\nChart.js\tchartjs\tchart.js\r\nOracle PeopleSoft\toracle\tpeopletools\r\n' > "$PRODUCT_NAMES_DB"
load_technology_names
assert_eq "Chart.js Chart.js Gitea" "$(normalize_tech chart) $(normalize_tech Chart.JS) $(normalize_tech GITEA)" "one spelling for each technology"
assert_eq "Oracle PeopleSoft" "$(normalize_tech 'oracle peoplesoft')" "the spelling of a product that only product-names.tsv has"
assert_eq "Jetty" "$(normalize_tech 'jetty(9.4.50.v20221201)')" "a name without the version in brackets"
assert_eq "yes no" "$(is_listed Gitea && printf yes) $(is_listed Meta-Author || printf no)" "page details are not technologies"
assert_eq "http://h/a http://h https://h/x" "$(plain_url 'http://h:80/a/?b#c') $(plain_url http://h:80) $(plain_url https://h:443/x)" "same page, different spelling"
record_finding "Technology" "chart" "3.5.0" "browser" "probing" >/dev/null 2>&1
assert_eq "cpe:2.3:a:chartjs:chart.js:3.5.0:*:*:*:*:*:*:*" "${FINDINGS_CPE23[Chart.js]:-}" "NVD's name from product-names.tsv, also with Windows line endings"

VERSION_PAGES_DB="$TEST_TMP/pages.tsv"
printf 'Gitea\t/api/v1/version\t"version":"[0-9]+(\\.[0-9]+)+\r\nChart.js\t/never\tx\n' > "$VERSION_PAGES_DB"
asked="$TEST_TMP/asked"; : > "$asked"
(
  fetch_page() { printf '%s\n' "$1" >> "$asked"; printf '{"version":"1.20.0"}'; }
  stage_deep_version_pages >/dev/null 2>&1
  record_finding "Technology" "Gitea" "" "browser" "probing" >/dev/null 2>&1
  stage_deep_version_pages >/dev/null 2>&1
  printf '%s' "${FINDINGS_VERSION[Gitea]:-}" > "$TEST_TMP/version"
)
assert_eq "1.20.0" "$(cat "$TEST_TMP/version")" "version from a public page"
assert_eq "1" "$(wc -l < "$asked" | tr -d ' ')" "a page is asked for only when its product was seen without a version"

printf 'Airflow\t/api/v1/version\t"version": *"[0-9]+(\\.[0-9]+)+\nVikunja\t/api\t"version":"[0-9]+(\\.[0-9]+)+\nNeo4j\t/\t"neo4j_version":"[0-9]+(\\.[0-9]+)+\talways\n' > "$VERSION_PAGES_DB"
(
  ARTIFACTS_DIR="$TEST_TMP/titled"; mkdir -p "$ARTIFACTS_DIR"
  printf '{"title":"Sign In - Airflow | Vikunja"}' > "$ARTIFACTS_DIR/browser.json"
  fetch_page() { case "$1" in *v1/version) printf '{"version": "2.5.1"}' ;; */) printf '{"neo4j_version":"5.5.0"}' ;; *) printf 'not here' ;; esac; }
  stage_deep_version_pages >/dev/null 2>&1
  printf '%s %s %s' "${FINDINGS_VERSION[Apache Airflow]:-}" "${FINDINGS_VERSION[Neo4j]:-}" "${FINDINGS_VERSION[Vikunja]:-none}" > "$TEST_TMP/version"
)
assert_eq "2.5.1 5.5.0 none" "$(cat "$TEST_TMP/version")" "a product named in the title counts only if its page answers"
versions_conflict 3.53.0 Exact 3.53.0-01 Exact; assert_eq "1" "$?" "a build number refines a version"
versions_conflict 1.0.0 Exact 1.0.0-beta Exact; assert_eq "0" "$?" "a pre-release is another version"

record_finding "Technology" "Nextcloud" "27.0.0" "nuclei" "deep" >/dev/null 2>&1
record_finding "Technology" "ownCloud" "27.0.0" "nuclei" "deep" >/dev/null 2>&1
drop_lookalikes
assert_eq "27.0.0 gone" "${FINDINGS_VERSION[Nextcloud]:-} ${FINDINGS_VERSION[ownCloud]:-gone}" "Nextcloud is not also ownCloud"

(
  node() { printf '{"url":"%s","technologies":[{"name":"Gitea","version":"","category":"Technology","type":"cookie","location":"i_like_gitea","value":"i_like_gitea","inferred":false}],"scripts":[{"file":"page_1.js","url":"http://h/a.js"}]}' "$TARGET_URL"; }
  timeout() { while [[ "$1" != node ]]; do shift; done; "$@"; }
  reset_findings
  stage_probing_browser >/dev/null 2>&1
  printf '%s %s' "${FINDINGS_SOURCES[Gitea]:-}" "$(cat "$RETIRE_MAP_FILE")" > "$TEST_TMP/browser"
)
assert_eq "browser page_1.js	http://h/a.js" "$(cat "$TEST_TMP/browser")" "browser results and scripts are used"
LISTED_NAMES=(); PRODUCT_NAMES=()

if command -v node >/dev/null; then
  node --test "$SCRIPT_DIR/tests/browser-detect.test.js" >/dev/null 2>&1
  assert_eq "0" "$?" "fingerprint comparison (node --test tests/browser-detect.test.js)"
fi
if node -e 'require("acorn"); require("acorn-walk")' 2>/dev/null; then
  node --test "$SCRIPT_DIR/tests/bundle-detect.test.js" >/dev/null 2>&1
  assert_eq "0" "$?" "packed library comparison (node --test tests/bundle-detect.test.js)"
fi

(
  node() { printf '%s\n' '{"name":"React Router","version":"6.21.0 - 7.0.0","majors":{"6":"6.21.0 - 6.24.0","7":"7.0.0"},"matched":45,"seen":45,"script":"/x/page_1.js"}' \
    '{"name":"Axios","version":"1.6.8","matched":88,"seen":88,"script":"/x/page_1.js"}' \
    '{"name":"Lodash","version":"","matched":70,"seen":78,"script":"/x/page_1.js"}' \
    '{"name":"jQuery","version":"1.0.0","matched":9,"seen":9,"script":"/x/page_1.js"}'; }
  timeout() { while [[ "$1" != node ]]; do shift; done; "$@"; }
  reset_findings
  mkdir -p "$JS_DIR"; : > "$JS_DIR/page_1.js"
  printf 'page_1.js\thttps://h/a.js\n' > "$RETIRE_MAP_FILE"
  LIBRARY_FUNCTIONS_DB="$RETIRE_MAP_FILE"
  record_finding "JavaScript" "React Router" "6" "library-signatures" "probing" "" "" "" "" "" "medium" >/dev/null 2>&1
  record_finding "JavaScript" "jQuery" "3.7.1" "retire" "probing" >/dev/null 2>&1
  stage_probing_library_functions >/dev/null 2>&1
  printf '%s|' "${FINDINGS_VERSION["React Router"]}" "${FINDINGS_VERSION[Axios]}" "${FINDINGS_VERSION[Lodash]}" \
    "${FINDINGS_VERSION[jQuery]}" "${FINDINGS_CONFLICT[jQuery]:-0}" > "$TEST_TMP/packed"
  grep -o '"url":"https://h/a.js"' <<< "${FINDINGS_EVIDENCE_JSON[Axios]}" >> "$TEST_TMP/packed"
)
assert_eq '6.21.0 - 6.24.0|1.6.8|Unknown|3.7.1|0|"url":"https://h/a.js"' "$(cat "$TEST_TMP/packed")" \
  "packed libraries: the range within a stated major version, a stated version stays"
versions_conflict "1.0.0 - 1.4.0" Range "1.3.0 - 1.9.0" Range; assert_eq "1" "$?" "ranges that overlap agree"
versions_conflict "1.0.0 - 1.4.0" Range "1.5.0 - 1.9.0" Range; assert_eq "0" "$?" "ranges apart from each other conflict"

# ---------------------------------------------------------------------------
# Versions from public files (release-files.tsv)
# ---------------------------------------------------------------------------
banner "release files"
assert_eq "4.1.5" "$(printf '4.1.4,4.1.5\n4.1.5,4.1.6,4.1.10\n' | narrow_releases)" "the only release with all files"
assert_eq "4.1.9 - 4.1.10" "$(printf '4.1.8,4.1.9,4.1.10\n4.1.9,4.1.10\n' | narrow_releases)" "several releases stay a range, in number order"
assert_eq "4.1.5 - 4.1.6" "$(printf '4.1.4,4.1.5\n4.1.6,4.1.7\n' | narrow_releases)" "a build between two releases is a range"
printf 'hello\n' > "$TEST_TMP/blob"
assert_eq "ce013625030ba8dba906f756967f9e9ca394464a" "$(git_blob_id "$TEST_TMP/blob")" "same id as git hash-object"

setup_env
RELEASE_FILES_DB="$TEST_TMP/release-files.tsv"
page_id="$(fetch_page https://example.com > "$TEST_TMP/page"; git_blob_id "$TEST_TMP/page")"
printf 'Moodle\t/a\t%s\t4.1.4,4.1.5\nMoodle\t/b\t%s\t4.1.5,4.1.6\nMoodle\t/c.js\t0000\t3.9.0\n' \
  "$page_id" "$page_id" > "$RELEASE_FILES_DB"
stage_deep_release_files >/dev/null 2>&1
assert_eq "" "${FINDINGS_VERSION[Moodle]:-}" "nothing is asked for a product that was not detected"
record_finding "CMS" "Moodle" "" "httpx" "probing" >/dev/null 2>&1
stage_deep_release_files >/dev/null 2>&1
assert_eq "4.1.5" "${FINDINGS_VERSION[Moodle]:-}" "version from matching files, unknown copies ignored"
assert_eq "Exact" "${FINDINGS_CONFIDENCE[Moodle]:-}" "one release left is an exact version"
reset_findings
sed -i 's/$/\r/' "$RELEASE_FILES_DB"
record_finding "CMS" "Moodle" "" "httpx" "probing" >/dev/null 2>&1
stage_deep_release_files >/dev/null 2>&1
assert_eq "4.1.5" "${FINDINGS_VERSION[Moodle]:-}" "same version from a table with Windows line endings"
record_finding "Technology" "PasswordField" "" "whatweb" "probing" >/dev/null 2>&1
assert_eq "" "${FINDINGS_VERSION[Passwordfield]:-}${FINDINGS_VERSION[PasswordField]:-}" "a login form is not a technology"

setup_env
mkdir -p "$TEST_TMP/cookie-fix"
for case in 'X-CSRFToken|' 'csrftoken|Django' 'django_language|Django'; do
  reset_findings
  printf '[{"plugins":{"Cookies":{"string":["%s"]},"Django":{}}}]' "${case%|*}" > "$TEST_TMP/cookie-fix/whatweb.json"
  VERS_FIXTURES="$TEST_TMP/cookie-fix" stage_probing_whatweb >/dev/null 2>&1
  found=""; [[ -v FINDINGS_VERSION[Django] ]] && found="Django"
  assert_eq "${case#*|}" "$found" "cookie ${case%|*}: Django only by its own cookies"
done

# ---------------------------------------------------------------------------
printf '\n============================================\n'
printf 'PASS: %d  FAIL: %d\n' "$PASS" "$FAIL"
if (( FAIL > 0 )); then
  printf 'Temporary files kept at %s\n' "$TEST_ROOT"
  exit 1
fi
[[ "${KEEP_TMP:-0}" == "1" ]] || rm -rf "$TEST_ROOT"
exit 0
