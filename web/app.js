// All displayed observations come from the same-origin API. Fixture constants are
// expectations for the synthetic comparison table, never substitute observations.
const $ = (id) => document.getElementById(id);
const number = new Intl.NumberFormat('ko-KR');
const clock = new Intl.DateTimeFormat('ko-KR', { timeZone: 'Asia/Seoul', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
const VIEWS = {
  overview: ['수집 개요', '악용이 확인된 취약점 목록의 변화와 데이터 수집 상태를 확인합니다.'],
  vulnerabilities: ['취약점 탐색', '저장된 CISA KEV 카탈로그에서 CVE·제조사·제품을 찾아봅니다.'],
  records: ['수집 기록', '날짜별 값과 수집 당시의 원본을 함께 확인합니다.'],
  changes: ['변경 비교', '두 수집본에서 추가·수정·목록 제외된 취약점을 확인합니다.'],
  watch: ['관심 제품', '관심 키워드와 일치하는 취약점과 새로 추가된 항목을 확인합니다.'],
  reports: ['검토 보고서', '직접 선택한 취약점을 수집 당시 출처·시각과 함께 정리합니다.'],
  glossary: ['보안 용어사전', '낯선 보안 용어를 뜻과 사용 맥락으로 살펴봅니다.'],
  lab: ['검증 실험실', '합성 시험 입력으로 실패·마지막 정상값·복구를 재현합니다.'],
};
const ERRORS = { none: '정상', timeout: '시간 초과', auth: '인증 실패', rate_limit: '요청 제한', offline: '연결 실패', schema_error: '응답 형식 오류' };
const FAILURE_FIXTURES = [
  ['T04-TIMEOUT', '시간 초과'], ['T04-AUTH-401', '인증 실패 · 401'],
  ['T04-RATE-429', '요청 제한 · 429'], ['T04-OFFLINE', '연결 끊김'], ['T04-SCHEMA-BREAK', '응답 형식 오류'],
];
const EXPECTED = {
  'T04-NORMAL-D1-A': { freshness: 'fresh', error_code: 'none', row_count: 1, stored_value: 100, delta: null, record_date: '2026-08-24' },
  'T04-NORMAL-D1-B': { freshness: 'fresh', error_code: 'none', row_count: 1, stored_value: 105, delta: null, record_date: '2026-08-24', source_time: null, same_record_id: true },
  'T04-NORMAL-D2': { freshness: 'fresh', error_code: 'none', row_count: 2, stored_value: 120, delta: 15, record_date: '2026-08-25' },
  'T04-RECOVER-D2': { freshness: 'fresh', error_code: 'none', row_count: 2, stored_value: 120, delta: 15, record_date: '2026-08-25' },
};
for (const [id, code] of [['T04-TIMEOUT', 'timeout'], ['T04-AUTH-401', 'auth'], ['T04-RATE-429', 'rate_limit'], ['T04-OFFLINE', 'offline'], ['T04-SCHEMA-BREAK', 'schema_error']]) {
  EXPECTED[id] = { freshness: 'stale', error_code: code, row_count: 1, stored_value: 105, delta: null, preserve_last_good: true };
}

let live = null;
let lab = null;
let currentView = 'overview';
let liveBusy = false;
let labBusy = false;
let labSession = null;
let fixtures = [];
let labApplied = null;
let anchorAId = null;
let beforeFailure = null;
let liveRequestFailed = false;
let labRequestFailed = false;
let selectedSnapshotId = null;
let snapshotRequest = 0;
let comparisonRequest = 0;
let toastTimer;
let vulnRequest = 0;
let vulnPage = 1;
let vulnPages = 0;
let vulnController;
let recentController;
const snapshots = new Map();
const knownSnapshots = new Map();
const TRANSLATION_PREFERENCE_KEY = 'kev-monitor:translation-enabled';
const TRANSLATION_CACHE_KEY = 'kev-monitor:translation-cache:v1';
const TRANSLATION_CACHE_LIMIT = 200 * 1024;
const translationCache = new Map();
const utf8 = new TextEncoder();
let translationEnabled = false;
let translationPreferencePersistent = true;
let translationCachePersistent = true;
let activeTranslation = null;
const WATCH_KEY = 'kev-monitor:watch:v1';
let watchSettings = { version: 1, keywords: [], baselineSnapshotId: null };
let watchStorageMessage = '';
let watchRequest = 0;
let watchVisible = 50;
let watchLatest = null;
let watchNewIds = new Set();
let watchCurrentMatches = [];
let watchLastSignature = '';
let watchEditRevision = 0;
let watchEditing = false;
const catalogs = new Map();
let overviewChangeKey = '';
let changesRequest = 0;
let changesController;
let changesPage = 1;
let changesPages = 0;
let changesLoaded = false;
let changesLoading = false;
let listedSnapshotId = null;
let reportSnapshot = null;
let reportSelecting = false;
const reportItems = new Map();
const GLOSSARY = [
  {
    "id": "cve",
    "term": "CVE",
    "pronunciation": "시브이이",
    "name": "공개 취약점 식별번호",
    "category": "취약점 정보",
    "aliases": [
      "취약점 번호",
      "Common Vulnerabilities and Exposures"
    ],
    "description": "공개된 취약점을 같은 이름으로 찾아보고 이야기하기 위한 고유 식별번호입니다. 영향을 받는 제품과 세부 조건은 연결된 원문에서 확인합니다.",
    "example": "CVE-2026-133469처럼 번호를 검색하면 해당 취약점의 설명과 권고 조치를 찾습니다.",
    "source_title": "CVE Program · CVE Records",
    "source_url": "https://www.cve.org/Resources/Media/Archives/OldWebsite/cve/identifiers/index.html",
    "meaning": "공개된 취약점을 같은 이름으로 찾아보고 이야기하기 위한 고유 식별번호입니다. 영향을 받는 제품과 세부 조건은 연결된 원문에서 확인합니다.",
    "url": "https://www.cve.org/Resources/Media/Archives/OldWebsite/cve/identifiers/index.html"
  },
  {
    "id": "kev",
    "term": "KEV",
    "pronunciation": "케이이브이",
    "name": "실제 악용이 확인된 취약점 목록",
    "category": "취약점 정보",
    "aliases": [
      "Known Exploited Vulnerabilities",
      "CISA"
    ],
    "description": "CISA가 실제 악용 사실을 확인해 등재한 취약점 카탈로그입니다. 이 앱은 카탈로그의 총수와 항목 변화를 수집합니다.",
    "example": "새로운 CVE가 목록에 추가되면 저장한 이전 카탈로그와 비교해 새 등재 항목으로 표시합니다.",
    "source_title": "CISA KEV 공식 미러",
    "source_url": "https://github.com/cisagov/kev-data",
    "meaning": "CISA가 실제 악용 사실을 확인해 등재한 취약점 카탈로그입니다. 이 앱은 카탈로그의 총수와 항목 변화를 수집합니다.",
    "url": "https://github.com/cisagov/kev-data"
  },
  {
    "id": "cwe",
    "term": "CWE",
    "pronunciation": "시더블유이",
    "name": "보안 약점 유형 분류",
    "category": "취약점 정보",
    "aliases": [
      "Common Weakness Enumeration",
      "약점 분류"
    ],
    "description": "소프트웨어와 하드웨어에서 나타나는 보안 약점의 유형을 모은 분류입니다. 취약점이 어떤 원인이나 유형과 관련되는지 이해할 때 사용합니다.",
    "example": "상세의 CWE 번호를 열면 해당 약점 유형에 관한 MITRE 설명을 확인할 수 있습니다.",
    "source_title": "MITRE · About CWE",
    "source_url": "https://cwe.mitre.org/about/index.html",
    "meaning": "소프트웨어와 하드웨어에서 나타나는 보안 약점의 유형을 모은 분류입니다. 취약점이 어떤 원인이나 유형과 관련되는지 이해할 때 사용합니다.",
    "url": "https://cwe.mitre.org/about/index.html"
  },
  {
    "id": "rce",
    "term": "RCE",
    "pronunciation": "알씨이",
    "name": "원격 코드 실행",
    "category": "공격과 영향",
    "aliases": [
      "Remote Code Execution",
      "code execution",
      "원격 실행"
    ],
    "description": "공격자가 네트워크를 통해 다른 시스템에서 의도하지 않은 코드를 실행할 수 있는 영향을 말합니다. 실제 실행 권한과 필요한 조건은 각 취약점 원문에 따라 다릅니다.",
    "example": "취약점 이름에 Remote Code Execution이 있으면 원문의 인증 필요 여부와 영향을 받는 버전을 함께 확인합니다.",
    "source_title": "MITRE ATT&CK · 공개 서비스 취약점 악용과 원격 코드 실행",
    "source_url": "https://attack.mitre.org/techniques/T1190/",
    "meaning": "공격자가 네트워크를 통해 다른 시스템에서 의도하지 않은 코드를 실행할 수 있는 영향을 말합니다. 실제 실행 권한과 필요한 조건은 각 취약점 원문에 따라 다릅니다.",
    "url": "https://attack.mitre.org/techniques/T1190/"
  },
  {
    "id": "sqli",
    "term": "SQL Injection",
    "pronunciation": "에스큐엘 인젝션",
    "name": "SQL 명령 주입",
    "category": "공격과 영향",
    "aliases": [
      "SQLi",
      "SQL 주입",
      "SQL Injection"
    ],
    "description": "외부 입력이 데이터베이스 명령의 일부로 해석되어 의도와 다른 쿼리를 실행하게 만드는 약점입니다. 방어에는 값과 SQL 구조를 분리하는 매개변수화 쿼리가 쓰입니다.",
    "example": "쇼핑몰의 검색어를 SQL 문자열에 직접 붙이는 대신 준비된 쿼리의 값으로 전달합니다.",
    "source_title": "OWASP · SQL Injection Prevention",
    "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    "meaning": "외부 입력이 데이터베이스 명령의 일부로 해석되어 의도와 다른 쿼리를 실행하게 만드는 약점입니다. 방어에는 값과 SQL 구조를 분리하는 매개변수화 쿼리가 쓰입니다.",
    "url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"
  },
  {
    "id": "xss",
    "term": "XSS",
    "pronunciation": "엑스에스에스",
    "name": "크로스 사이트 스크립팅",
    "category": "공격과 영향",
    "aliases": [
      "Cross Site Scripting",
      "스크립팅"
    ],
    "description": "신뢰할 수 없는 입력이 웹페이지의 실행 코드로 해석되어 사용자의 브라우저에서 동작하는 문제입니다. 출력 위치에 맞는 인코딩과 안전한 DOM 사용이 중요합니다.",
    "example": "이 앱은 외부 설명을 HTML로 붙이지 않고 textContent로 표시합니다.",
    "source_title": "OWASP · XSS Prevention",
    "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    "meaning": "신뢰할 수 없는 입력이 웹페이지의 실행 코드로 해석되어 사용자의 브라우저에서 동작하는 문제입니다. 출력 위치에 맞는 인코딩과 안전한 DOM 사용이 중요합니다.",
    "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
  },
  {
    "id": "authentication",
    "term": "Authentication",
    "pronunciation": "어센티케이션",
    "name": "인증",
    "category": "접근과 권한",
    "aliases": [
      "로그인",
      "인증"
    ],
    "description": "접근하는 사용자가 누구인지 확인하는 과정입니다. 비밀번호나 다른 인증 수단으로 신원을 확인합니다.",
    "example": "앱 사용자의 로그인과 외부 원천이 HTTP401을 반환하는 상황은 서로 다른 위치에서 일어납니다.",
    "source_title": "OWASP · Authentication",
    "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
    "meaning": "접근하는 사용자가 누구인지 확인하는 과정입니다. 비밀번호나 다른 인증 수단으로 신원을 확인합니다.",
    "url": "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"
  },
  {
    "id": "authorization",
    "term": "Authorization",
    "pronunciation": "오서라이제이션",
    "name": "인가",
    "category": "접근과 권한",
    "aliases": [
      "권한 확인",
      "인가",
      "access control"
    ],
    "description": "확인된 사용자가 어떤 자료나 기능에 접근할 수 있는지 판단하는 과정입니다. 기능을 실행할 때마다 필요한 권한을 확인해야 합니다.",
    "example": "일반 회원에게 관리자 기능 실행 권한이 있는지 검사합니다.",
    "source_title": "OWASP · Authorization",
    "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
    "meaning": "확인된 사용자가 어떤 자료나 기능에 접근할 수 있는지 판단하는 과정입니다. 기능을 실행할 때마다 필요한 권한을 확인해야 합니다.",
    "url": "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html"
  },
  {
    "id": "auth-bypass",
    "term": "Authentication Bypass",
    "pronunciation": "어센티케이션 바이패스",
    "name": "인증 우회",
    "category": "접근과 권한",
    "aliases": [
      "인증 우회",
      "bypass authentication",
      "improper authentication"
    ],
    "description": "신원 확인 절차의 약점을 이용해 정상 인증 없이 보호된 기능에 접근하는 상황입니다. 필요한 조건과 가능한 동작은 해당 취약점의 설명에서 확인합니다.",
    "example": "원문에 bypass authentication이 있으면 공격에 기존 계정이 필요한지 함께 읽습니다.",
    "source_title": "MITRE · Improper Authentication",
    "source_url": "https://cwe.mitre.org/data/definitions/287.html",
    "meaning": "신원 확인 절차의 약점을 이용해 정상 인증 없이 보호된 기능에 접근하는 상황입니다. 필요한 조건과 가능한 동작은 해당 취약점의 설명에서 확인합니다.",
    "url": "https://cwe.mitre.org/data/definitions/287.html"
  },
  {
    "id": "privilege",
    "term": "Privilege Escalation",
    "pronunciation": "프리빌리지 에스컬레이션",
    "name": "권한 상승",
    "category": "접근과 권한",
    "aliases": [
      "권한 상승",
      "elevation of privilege",
      "administrative privileges"
    ],
    "description": "원래 허용된 범위를 넘어 더 높은 권한으로 동작하게 되는 영향입니다. 권한 관리의 약점과 연결될 수 있습니다.",
    "example": "일반 사용자 권한의 공격이 관리자 권한으로 이어지는지 원문의 영향을 확인합니다.",
    "source_title": "MITRE · Improper Privilege Management",
    "source_url": "https://cwe.mitre.org/data/definitions/269.html",
    "meaning": "원래 허용된 범위를 넘어 더 높은 권한으로 동작하게 되는 영향입니다. 권한 관리의 약점과 연결될 수 있습니다.",
    "url": "https://cwe.mitre.org/data/definitions/269.html"
  },
  {
    "id": "ransomware",
    "term": "Ransomware",
    "pronunciation": "랜섬웨어",
    "name": "데이터 접근을 막고 금전을 요구하는 악성 공격",
    "category": "공격과 영향",
    "aliases": [
      "랜섬웨어",
      "ransom"
    ],
    "description": "파일이나 시스템의 접근을 막거나 데이터를 암호화하고 복구를 대가로 금전을 요구하는 공격입니다.",
    "example": "상세의 랜섬웨어 활용 확인 항목으로 CISA의 확인 상태를 읽습니다.",
    "source_title": "NIST · Ransomware",
    "source_url": "https://www.nist.gov/itl/smallbusinesscyber/guidance-topic/ransomware",
    "meaning": "파일이나 시스템의 접근을 막거나 데이터를 암호화하고 복구를 대가로 금전을 요구하는 공격입니다.",
    "url": "https://www.nist.gov/itl/smallbusinesscyber/guidance-topic/ransomware"
  },
  {
    "id": "known-unknown",
    "term": "Known / Unknown",
    "pronunciation": "노운 / 언노운",
    "name": "랜섬웨어 활용 확인 상태",
    "category": "취약점 정보",
    "aliases": [
      "Known",
      "Unknown",
      "확인되지 않음"
    ],
    "description": "Known은 해당 취약점의 랜섬웨어 활용이 확인됐다는 뜻입니다. Unknown은 CISA가 활용 사실을 확인하지 못한 상태이므로 안전 판정으로 사용하지 않습니다.",
    "example": "Unknown 항목도 원문의 영향과 권고 조치를 함께 검토합니다.",
    "source_title": "CISA · KEV 데이터 스키마",
    "source_url": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json",
    "meaning": "Known은 해당 취약점의 랜섬웨어 활용이 확인됐다는 뜻입니다. Unknown은 CISA가 활용 사실을 확인하지 못한 상태이므로 안전 판정으로 사용하지 않습니다.",
    "url": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json"
  },
  {
    "id": "source-time",
    "term": "Source Time",
    "pronunciation": "소스 타임",
    "name": "원천 배포 시각",
    "category": "이 앱의 데이터",
    "aliases": [
      "dateReleased",
      "출처 시각",
      "원문 게시"
    ],
    "description": "이 앱에서는 CISA가 카탈로그를 배포한 시각입니다. 서버가 실제로 가져온 시각은 별도 조회 시각으로 표시합니다.",
    "example": "카탈로그 배포 뒤 며칠 후 다시 조회해도 새 조회 시각은 별도로 저장됩니다.",
    "source_title": "CISA · dateReleased 정의",
    "source_url": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json",
    "meaning": "이 앱에서는 CISA가 카탈로그를 배포한 시각입니다. 서버가 실제로 가져온 시각은 별도 조회 시각으로 표시합니다.",
    "url": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json"
  },
  {
    "id": "stale",
    "term": "Stale",
    "pronunciation": "스테일",
    "name": "현재 조회를 확인하지 못한 마지막 정상값",
    "category": "이 앱의 데이터",
    "aliases": [
      "오래된 값",
      "마지막 정상값"
    ],
    "description": "이 앱에서 마지막 정상값은 남아 있지만 최근 조회가 실패한 상태입니다. 실패 이유와 최근 시도 시각을 함께 확인합니다.",
    "example": "시간초과가 나도 마지막 정상값105를 지우지 않고 timeout과 stale을 따로 표시합니다.",
    "source_title": "KEV Monitor의 저장·상태 규칙",
    "source_url": null,
    "meaning": "이 앱에서 마지막 정상값은 남아 있지만 최근 조회가 실패한 상태입니다. 실패 이유와 최근 시도 시각을 함께 확인합니다.",
    "url": null
  },
  {
    "id": "upsert",
    "term": "Upsert",
    "pronunciation": "업서트",
    "name": "있으면 갱신하고 없으면 추가",
    "category": "이 앱의 데이터",
    "aliases": [
      "insert update",
      "중복 없는 저장"
    ],
    "description": "같은 키의 행이 있으면 값을 갱신하고 없으면 새 행을 저장하는 방식입니다. 이 앱의 키는 지표와 KST기준 날짜입니다.",
    "example": "같은 날 100에서 105로 바뀌면 같은 일별 행을 갱신하고, 다른 날짜에는 새 행을 만듭니다.",
    "source_title": "SQLite · UPSERT",
    "source_url": "https://www.sqlite.org/lang_upsert.html",
    "meaning": "같은 키의 행이 있으면 값을 갱신하고 없으면 새 행을 저장하는 방식입니다. 이 앱의 키는 지표와 KST기준 날짜입니다.",
    "url": "https://www.sqlite.org/lang_upsert.html"
  },
  {
    "id": "snapshot",
    "term": "Snapshot",
    "pronunciation": "스냅샷",
    "name": "수집 당시 상태의 보존본",
    "category": "이 앱의 데이터",
    "aliases": [
      "스냅샷",
      "저장 버전"
    ],
    "description": "성공한 수집의 원문과 당시 정규화값을 보관한 버전입니다. 나중에 자료가 바뀌어도 해당 번호의 값을 다시 열 수 있습니다.",
    "example": "보고서에 고른 CVE는 선택한 스냅샷의 원문과 출처 시각을 기준으로 고정합니다.",
    "source_title": "KEV Monitor의 저장·상태 규칙",
    "source_url": null,
    "meaning": "성공한 수집의 원문과 당시 정규화값을 보관한 버전입니다. 나중에 자료가 바뀌어도 해당 번호의 값을 다시 열 수 있습니다.",
    "url": null
  },
  {
    "id": "rate-limit",
    "term": "Rate Limit",
    "pronunciation": "레이트 리밋",
    "name": "요청 횟수 제한",
    "category": "이 앱의 데이터",
    "aliases": [
      "429",
      "호출 제한",
      "요청 제한"
    ],
    "description": "외부 서비스가 일정 시간의 요청 수를 제한하는 상황입니다. HTTP429가 오면 제한 상태를 표시하고 마지막 정상값을 유지합니다.",
    "example": "검증실험실의 호출 제한 입력에서 rate_limit 상태를 확인합니다.",
    "source_title": "MDN · HTTP 429",
    "source_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/429",
    "meaning": "외부 서비스가 일정 시간의 요청 수를 제한하는 상황입니다. HTTP429가 오면 제한 상태를 표시하고 마지막 정상값을 유지합니다.",
    "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/429"
  },
  {
    "id": "kst",
    "term": "KST / Asia/Seoul",
    "pronunciation": "케이에스티 / 아시아 서울",
    "name": "한국 기준 시각과 날짜",
    "category": "이 앱의 데이터",
    "aliases": [
      "KST",
      "한국시간",
      "Asia/Seoul",
      "조회 날짜"
    ],
    "description": "이 앱은 실제 서버 조회 시각을 한국 기준으로 바꿔 일별 기록 날짜를 정합니다. 같은 KST 날짜는 한 행으로 갱신합니다.",
    "example": "UTC 15시가 지나면 한국은 다음 날 0시이므로 조회 일별 행도 다음 날로 생성됩니다.",
    "source_title": "KEV Monitor의 저장·상태 규칙",
    "source_url": null,
    "meaning": "이 앱은 실제 서버 조회 시각을 한국 기준으로 바꿔 일별 기록 날짜를 정합니다. 같은 KST 날짜는 한 행으로 갱신합니다.",
    "url": null
  }
];

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}
function text(id, value) { $(id).textContent = value; }
function valueText(value) { return value === null || value === undefined ? '—' : typeof value === 'number' ? number.format(value) : String(value); }
function deltaText(value) { return value === null || value === undefined ? '—' : `${value > 0 ? '+' : ''}${number.format(value)}`; }
function timeText(value) {
  if (!value) return '원천 미제공';
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && /(?:Z|[+-]\d{2}:?\d{2})$/i.test(value) ? `${clock.format(date)} KST` : '시각 확인 불가';
}
function safeURL(value) {
  try { const url = new URL(value); return ['http:', 'https:'].includes(url.protocol) ? url.href : null; } catch { return null; }
}
function link(value, label) {
  const href = safeURL(value);
  if (!href) return el('span', null, label || value || '원천 미제공');
  const node = el('a', null, label || value);
  node.href = href; node.target = '_blank'; node.rel = 'noopener noreferrer';
  return node;
}
function button(label, handler, className = 'button small') {
  const node = el('button', className, label); node.type = 'button'; node.addEventListener('click', handler); return node;
}
function emptyRow(target, columns, message) {
  const row = el('tr'); const cell = el('td', 'empty-cell', message); cell.colSpan = columns; row.append(cell); target.replaceChildren(row);
}
function tableCell(label, content, className) {
  const cell = el('td', className); cell.dataset.label = label;
  if (content instanceof Node) cell.append(content); else cell.textContent = String(content ?? '—');
  return cell;
}
function toast(message, error = false) {
  clearTimeout(toastTimer); text('toast', message); $('toast').dataset.kind = error ? 'error' : 'info'; $('toast').hidden = false;
  toastTimer = setTimeout(() => { $('toast').hidden = true; }, 6000);
}
async function request(path, body, signal) {
  let response;
  try {
    response = await fetch(path, { method: body === undefined ? 'GET' : 'POST', headers: body === undefined ? { Accept: 'application/json' } : { Accept: 'application/json', 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store', signal });
  } catch (error) {
    if (error.name === 'AbortError') throw error;
    throw new Error('서버에 연결하지 못했습니다. 화면의 마지막 정상 기록을 유지합니다. 잠시 후 다시 시도해 주세요.');
  }
  if (!response.ok) throw new Error(response.status === 404 ? '해당 기록을 찾을 수 없습니다. 스냅샷 번호를 확인해 주세요.' : `요청을 처리하지 못했습니다 (${response.status}). 기존 기록을 유지합니다.`);
  try { return await response.json(); } catch { throw new Error('서버 응답 형식을 확인할 수 없습니다. 기존 기록을 유지합니다.'); }
}
function validState(state, mode) {
  if (!state || state.mode !== mode || !state.status || !Array.isArray(state.daily) || !Array.isArray(state.attempts)) throw new Error('응답의 데이터 구분을 확인할 수 없습니다. 기존 화면을 유지합니다.');
  return state;
}
function stateBanner(prefix, state, loading = false, requestFailed = false) {
  const banner = $(`${prefix}-status`);
  if (loading) {
    banner.dataset.status = 'loading'; text(`${prefix}-status-title`, prefix === 'lab' ? '합성 입력을 처리하고 있습니다' : '원천을 조회하고 있습니다');
    text(`${prefix}-status-message`, '마지막 정상 값은 처리 중에도 유지합니다.'); text(`${prefix}-status-badge`, '처리 중'); return;
  }
  if (requestFailed) return;
  const freshness = state?.status.freshness || 'empty';
  const code = state?.status.error_code || 'none';
  const failed = code !== 'none';
  banner.dataset.status = failed ? (state?.reading ? 'stale' : 'error') : freshness;
  text(`${prefix}-status-title`, failed ? `${ERRORS[code] || '수집 실패'} · ${state?.reading ? '마지막 정상 값 유지' : '첫 정상 수집 대기'}` : freshness === 'fresh' ? '정상 수집 완료' : '아직 정상 수집 기록이 없습니다');
  text(`${prefix}-status-message`, state?.status.message || (prefix === 'lab' ? '시험 입력을 적용해 주세요.' : '지금 수집을 누르면 실제 원천을 조회합니다.'));
  text(`${prefix}-status-badge`, failed ? (state?.reading ? 'STALE' : '실패') : freshness === 'fresh' ? 'FRESH' : '값 없음');
}
function showRequestFailure(prefix, message) {
  $(`${prefix}-status`).dataset.status = 'error';
  text(`${prefix}-status-title`, '서버 응답을 확인하지 못했습니다');
  text(`${prefix}-status-message`, message);
  text(`${prefix}-status-badge`, '연결 확인');
}
function previousNote(state) {
  return state?.delta === null || state?.delta === undefined ? '앞선 저장 날짜가 없어 비교 대기 중입니다.' : `${state.previous_date || '앞선 저장일'} 기록 대비 · 같은 날짜 재조회는 새 날짜를 만들지 않습니다.`;
}
function scheduleText(state) {
  if (!state?.schedule) return '자동 수집 설정을 확인할 수 없습니다.';
  if (!state.schedule.enabled) return '자동 수집 꺼짐 · 지금 수집으로만 조회합니다.';
  return `서버 자동 수집 ${number.format(state.schedule.interval_seconds)}초 간격 · 다음 예정 ${state.schedule.next_run_at ? timeText(state.schedule.next_run_at) : '대기 중'}`;
}
function renderLive(state) {
  live = state; liveRequestFailed = false;
  const reading = state.reading;
  stateBanner('live', state);
  text('live-count', valueText(reading?.normalized_value)); text('live-unit', reading?.unit || '건');
  text('live-count-note', reading ? `기록일 ${reading.record_date} · CISA 카탈로그의 전체 등재 수` : '아직 정상 수집 기록이 없습니다.');
  text('live-delta', deltaText(state.delta)); text('live-delta-note', previousNote(state));
  text('source-release', reading ? timeText(reading.source_time) : '—');
  text('live-fetched', reading ? timeText(reading.fetched_at) : '—');
  text('live-attempt', state.status.last_attempt_at ? timeText(state.status.last_attempt_at) : '아직 시도하지 않음');
  const href = safeURL(reading?.source_url);
  $('source-link').href = href || 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
  text('source-link', reading?.source_name || 'CISA KEV Catalog');
  text('schedule-note', scheduleText(state));
  text('history-count', `${state.daily.length}개 날짜`); text('record-count', `${state.daily.length}개 날짜`);
  renderDaily('overview-history', state.daily, false);
  renderDaily('records-days', state.daily, true);
  renderChart(state.daily);
  renderAttempts(state.attempts);
  collectSnapshotChoices(state);
  renderVersions();
  updateComparisonDefaults();
  void refreshOverviewChanges();
  void refreshWatch();
  syncReportSelection();
}
function renderDaily(id, rows, records = false) {
  const target = $(id); const fragment = document.createDocumentFragment();
  for (const row of [...rows].reverse()) {
    const tr = el('tr');
    tr.append(tableCell(id === 'lab-history' ? '합성 날짜' : '기록일 · KST', row.record_date), tableCell('값 · 단위', `${valueText(row.normalized_value)} ${row.unit}`), tableCell('앞선 저장일 대비', deltaText(row.delta)));
    if (records) {
      tr.append(tableCell('최근 성공 조회', timeText(row.fetched_at)));
      const open = button(`스냅샷 #${row.snapshot_id}`, () => navigateSnapshot(row.snapshot_id));
      tr.append(tableCell('기록 보기', open));
    } else tr.append(tableCell('원문 버전', row.catalog_version || '스냅샷 상세에서 확인'));
    fragment.append(tr);
  }
  if (!rows.length) emptyRow(target, records ? 5 : 4, '저장된 날짜가 없습니다.'); else target.replaceChildren(fragment);
}
function renderChart(rows) {
  const target = $('history-chart');
  const actual = rows.filter((row) => Number.isFinite(row.normalized_value) && /^\d{4}-\d{2}-\d{2}$/.test(row.record_date)).sort((a, b) => a.record_date.localeCompare(b.record_date)).slice(-30);
  if (!actual.length) { target.replaceChildren(el('p', 'empty-state', '첫 정상 수집을 마치면 일별 기록이 표시됩니다.')); return; }
  const NS = 'http://www.w3.org/2000/svg';
  const svgNode = (name, attrs, textValue) => { const node = document.createElementNS(NS, name); for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value); if (textValue !== undefined) node.textContent = textValue; return node; };
  const svg = svgNode('svg', { viewBox: '0 0 960 186', role: 'img', 'aria-label': `실제 저장 ${actual.length}개 날짜의 등재 총수. ${actual.map((r) => `${r.record_date} ${r.normalized_value}${r.unit}`).join(', ')}` });
  const values = actual.map((row) => row.normalized_value); const low = Math.min(...values); const high = Math.max(...values);
  const span = Math.max(high - low, 2); const padding = Math.max(1, Math.ceil(span * .15)); const min = Math.max(0, low - padding); const max = high + padding;
  const y = (value) => 140 - ((value - min) / (max - min)) * 105;
  const dates = actual.map((row) => Date.parse(`${row.record_date}T00:00:00Z`));
  const firstDate = dates[0]; const lastDate = dates.at(-1);
  const x = (i) => actual.length === 1 || firstDate === lastDate ? 480 : 80 + (dates[i] - firstDate) / (lastDate - firstDate) * 800;
  for (const fraction of [0, .5, 1]) {
    const gy = 140 - fraction * 105;
    svg.append(svgNode('line', { x1: 78, x2: 900, y1: gy, y2: gy, class: 'grid-line' }), svgNode('text', { x: 65, y: gy + 4, 'text-anchor': 'end' }, number.format(Math.round(min + fraction * (max - min)))));
  }
  if (actual.length > 1) svg.append(svgNode('polyline', { points: actual.map((row, index) => `${x(index)},${y(row.normalized_value)}`).join(' '), class: 'chart-line' }));
  actual.forEach((row, index) => {
    const point = svgNode('circle', { cx: x(index), cy: y(row.normalized_value), r: 4.5, class: 'chart-point' }); point.append(svgNode('title', {}, `${row.record_date} · ${valueText(row.normalized_value)} ${row.unit}`)); svg.append(point);
    if (actual.length < 6 || index === 0 || index === actual.length - 1) svg.append(svgNode('text', { x: x(index), y: 170, 'text-anchor': 'middle' }, row.record_date));
    if (actual.length < 6) svg.append(svgNode('text', { x: x(index), y: y(row.normalized_value) - 12, 'text-anchor': 'middle', class: 'chart-value' }, number.format(row.normalized_value)));
  });
  target.replaceChildren(svg, el('p', 'chart-explanation', actual.length === 1 ? '현재 한 날짜만 저장되어 있습니다. 다음 실제 기록일이 생기면 변화가 표시됩니다.' : '점은 실제 저장 날짜입니다. 중간에 비어 있는 날짜의 값은 만들지 않습니다.'));
}
async function loadLive(collect = false, quiet = false) {
  if (liveBusy) return;
  liveBusy = true; $('live-refresh').disabled = true;
  if (!quiet) stateBanner('live', live, true);
  try {
    const state = validState(await request(collect ? '/api/collect' : '/api/state', collect ? {} : undefined), 'live');
    const changed = state.catalog?.version !== live?.catalog?.version || state.reading?.fetched_at !== live?.reading?.fetched_at;
    renderLive(state);
    if (changed || !quiet) { await Promise.allSettled([loadVulnerabilities(vulnPage), loadRecent()]); }
  } catch (error) { liveRequestFailed = true; showRequestFailure('live', error.message); if (!quiet) toast(error.message, true); }
  finally { liveBusy = false; $('live-refresh').disabled = false; }
}

function makeVulnButton(item, label = '상세 보기') { return button(label, () => showVulnerability(item)); }
async function loadRecent() {
  recentController?.abort(); recentController = new AbortController();
  try {
    const data = await request('/api/vulnerabilities?page=1&limit=3', undefined, recentController.signal);
    const target = $('recent-vulnerabilities');
    if (!data.items?.length) { target.replaceChildren(el('p', 'empty-state', '정상 수집 후 목록을 확인할 수 있습니다.')); return; }
    const fragment = document.createDocumentFragment();
    for (const item of data.items) {
      const article = el('article', 'recent-item'); article.append(makeVulnButton(item, item.cveID || 'CVE 미제공'), el('h3', null, item.vulnerabilityName || item.product || '제목 미제공'), el('p', null, `${item.vendorProject || '제조사 미제공'} · ${item.dateAdded || '등재일 미제공'}`)); fragment.append(article);
    }
    target.replaceChildren(fragment);
  } catch (error) { if (error.name !== 'AbortError' && !$('recent-vulnerabilities').querySelector('.recent-item')) $('recent-vulnerabilities').replaceChildren(el('p', 'request-error', error.message)); }
}
async function loadVulnerabilities(page = 1) {
  const serial = ++vulnRequest; vulnController?.abort(); vulnController = new AbortController();
  const query = new URLSearchParams({ q: $('vuln-search').value.trim(), vendor: $('vuln-vendor').value, ransomware: $('vuln-ransomware').value, page: String(page), limit: '20' });
  $('vuln-prev').disabled = true; $('vuln-next').disabled = true;
  try {
    const data = await request(`/api/vulnerabilities?${query}`, undefined, vulnController.signal);
    if (serial !== vulnRequest) return;
    vulnPage = data.page; vulnPages = data.pages;
    const selected = $('vuln-vendor').value;
    const all = el('option', null, '전체 제조사'); all.value = '';
    const options = [all]; for (const vendor of data.vendors || []) { const option = el('option', null, vendor); option.value = vendor; options.push(option); }
    $('vuln-vendor').replaceChildren(...options); $('vuln-vendor').value = selected;
    text('vuln-count', `${number.format(data.total)}건`);
    text('vuln-page-label', data.total ? `${data.page} / ${Math.max(1, data.pages)} 페이지` : '검색 결과 0건');
    const fragment = document.createDocumentFragment();
    for (const item of data.items || []) {
      const tr = el('tr'); const product = el('div', 'vuln-product', item.vulnerabilityName || item.product || '이름 미제공'); product.append(el('small', null, `${item.vendorProject || '—'} · ${item.product || '—'}`));
      const cve = el('div');
      const select = el('label', 'report-check'); const check = el('input'); check.type = 'checkbox'; check.dataset.reportCve = item.cveID || ''; check.dataset.reportSnapshot = data.snapshot_id || '';
      check.checked = reportItems.has(item.cveID) && reportSnapshot?.id === data.snapshot_id;
      check.disabled = !data.snapshot_id || reportSelecting || Boolean(reportSnapshot && reportSnapshot.id !== data.snapshot_id);
      check.addEventListener('change', () => { void selectReportItem(item, data.snapshot_id, check); });
      select.append(check, el('span', 'sr-only', `${item.cveID} 보고서에 선택`)); cve.append(select, el('strong', 'mono', item.cveID || 'CVE 미제공'));
      const ransomware = el('span', item.knownRansomwareCampaignUse === 'Known' ? 'pill known' : 'pill', item.knownRansomwareCampaignUse === 'Known' ? 'Known · 확인됨' : item.knownRansomwareCampaignUse === 'Unknown' ? 'Unknown' : '원천 미제공');
      tr.append(tableCell('CVE', cve), tableCell('취약점 · 제품', product), tableCell('원문 등재일', item.dateAdded), tableCell('랜섬웨어 활용', ransomware), tableCell('상세', makeVulnButton(item)));
      fragment.append(tr);
    }
    if (data.items?.length) $('vuln-list').replaceChildren(fragment); else emptyRow($('vuln-list'), 5, live?.reading ? '검색 조건에 맞는 취약점이 없습니다.' : '먼저 실제 원천을 수집해 주세요.');
    listedSnapshotId = snapshotID(data.snapshot_id); syncReportSelection();
  } catch (error) { if (error.name !== 'AbortError' && serial === vulnRequest) toast(error.message, true); }
  finally { if (serial === vulnRequest) { $('vuln-prev').disabled = vulnPage <= 1; $('vuln-next').disabled = vulnPage >= vulnPages; } }
}
function detailList(entries) {
  const dl = el('dl', 'detail-list');
  for (const [label, value] of entries) { const div = el('div'); const dd = el('dd'); if (value instanceof Node) dd.append(value); else dd.textContent = String(value ?? '원천 미제공'); div.append(el('dt', null, label), dd); dl.append(div); }
  return dl;
}
function linkedNotes(value) {
  const fragment = document.createDocumentFragment(); const input = String(value || '원천 미제공');
  const regex = /https?:\/\/[^\s<>"']+/g; let start = 0;
  for (const match of input.matchAll(regex)) { fragment.append(document.createTextNode(input.slice(start, match.index))); fragment.append(link(match[0], match[0])); start = match.index + match[0].length; }
  fragment.append(document.createTextNode(input.slice(start))); const p = el('p'); p.append(fragment); return p;
}
function translationKey(entry) {
  return JSON.stringify([entry.cveID, entry.sourceLanguage, entry.targetLanguage, ...entry.source]);
}
function validTranslationEntry(entry) {
  return entry && typeof entry.cveID === 'string' && entry.sourceLanguage === 'en' && entry.targetLanguage === 'ko' &&
    Array.isArray(entry.source) && entry.source.length === 3 && entry.source.every((value) => typeof value === 'string') &&
    Array.isArray(entry.translated) && entry.translated.length === 3 && entry.translated.every((value) => typeof value === 'string') &&
    entry.source.every((value, index) => value.trim() ? Boolean(entry.translated[index].trim()) : entry.translated[index] === value) && typeof entry.createdAt === 'string';
}
function cacheJSON() { return JSON.stringify({ version: 1, entries: [...translationCache.values()] }); }
function boundTranslationCache() {
  while (translationCache.size > 30 || utf8.encode(cacheJSON()).byteLength > TRANSLATION_CACHE_LIMIT) translationCache.delete(translationCache.keys().next().value);
}
function loadTranslationSettings() {
  try { translationEnabled = localStorage.getItem(TRANSLATION_PREFERENCE_KEY) === 'true'; } catch { translationPreferencePersistent = false; }
  try {
    const raw = localStorage.getItem(TRANSLATION_CACHE_KEY);
    if (!raw) return;
    if (utf8.encode(raw).byteLength > TRANSLATION_CACHE_LIMIT) return;
    const data = JSON.parse(raw);
    if (data.version !== 1 || !Array.isArray(data.entries)) return;
    for (const entry of data.entries) if (validTranslationEntry(entry)) translationCache.set(translationKey(entry), entry);
    boundTranslationCache();
    if (data.entries.length > 30) localStorage.setItem(TRANSLATION_CACHE_KEY, cacheJSON());
  } catch { translationCachePersistent = false; }
}
function saveTranslationPreference() {
  try { localStorage.setItem(TRANSLATION_PREFERENCE_KEY, String(translationEnabled)); translationPreferencePersistent = true; }
  catch { translationPreferencePersistent = false; }
}
function cacheTranslation(context, translated) {
  const entry = { cveID: context.cveID, sourceLanguage: 'en', targetLanguage: 'ko', source: [...context.source], translated: [...translated], createdAt: new Date().toISOString() };
  if (utf8.encode(JSON.stringify({ version: 1, entries: [entry] })).byteLength > TRANSLATION_CACHE_LIMIT) return '이 번역은 저장 한도를 넘어 현재 화면에서만 표시합니다.';
  const key = translationKey(entry); translationCache.delete(key); translationCache.set(key, entry); boundTranslationCache();
  try { localStorage.setItem(TRANSLATION_CACHE_KEY, cacheJSON()); translationCachePersistent = true; }
  catch { translationCachePersistent = false; }
  return translationCachePersistent ? '이 브라우저에 저장했습니다. 같은 원문은 다시 번역하지 않습니다.' : '브라우저 저장이 제한되어 번역은 이 탭의 메모리에만 보관합니다.';
}
function translationCurrent(context, run = context.run) {
  return activeTranslation === context && context.run === run && $('vuln-dialog').open;
}
function stopTranslation(context = activeTranslation) {
  if (!context) return;
  context.run += 1;
  context.controller?.abort(); context.controller = null;
  if (context.translator) { try { context.translator.destroy(); } catch { /* Already released by abort. */ } }
  context.translator = null; context.running = false;
  context.cancel.hidden = true; context.progress.hidden = true;
}
function disposeTranslation() { stopTranslation(); activeTranslation = null; }
function translationSupportReason() {
  if (!window.isSecureContext) return '이 주소는 보안 연결이 아닙니다. HTTPS 또는 localhost에서 번역을 사용할 수 있습니다.';
  if (!globalThis.Translator || typeof globalThis.Translator.create !== 'function' || typeof globalThis.Translator.availability !== 'function') return '이 브라우저는 내장 번역을 지원하지 않습니다. 지원되는 데스크톱 Chrome에서 열거나 영문 원문을 복사해 주세요.';
  return null;
}
function translationNote(context, message = '') {
  const notes = [message];
  if (!translationPreferencePersistent) notes.push('자동 번역 설정은 이 탭에서만 유지합니다.');
  context.note.textContent = notes.filter(Boolean).join(' ');
}
function syncTranslationToggle(context) {
  context.toggle.textContent = `한국어 자동 번역 ${translationEnabled ? '끄기' : '켜기'}`;
  context.toggle.setAttribute('aria-pressed', String(translationEnabled));
  const cached = translationCache.has(context.key);
  context.toggle.disabled = !translationEnabled && !cached && Boolean(context.unsupported || context.availability === 'unavailable');
}
function idleTranslationStatus(context) {
  if (context.unsupported) context.status.textContent = context.unsupported;
  else if (context.availability === 'unavailable') context.status.textContent = '이 기기에서 영어 → 한국어 번역 모델을 사용할 수 없습니다. 영문 원문은 그대로 확인할 수 있습니다.';
  else if (context.availability === 'downloadable') context.status.textContent = '첫 사용에는 영어 → 한국어 번역 모델 다운로드가 필요합니다. 번역을 켜면 브라우저가 준비합니다.';
  else if (context.availability === 'downloading') context.status.textContent = '번역 모델을 다운로드하고 있습니다. 번역을 켜면 준비 상태를 확인합니다.';
  else if (context.availability === 'available') context.status.textContent = translationEnabled ? '한국어 자동 번역이 켜져 있습니다. 이 상세 번역을 눌러 시작해 주세요.' : '영어 → 한국어 번역을 사용할 수 있습니다. 번역을 켜면 이 기기에서 처리합니다.';
  else context.status.textContent = '원문을 표시하고 있습니다. 번역을 켜면 이 브라우저에서 한국어로 번역합니다.';
}
async function inspectTranslationAvailability(context) {
  if (context.unsupported) return;
  try {
    const value = await globalThis.Translator.availability({ sourceLanguage: 'en', targetLanguage: 'ko' });
    if (activeTranslation !== context) return;
    context.availability = value;
    if (context.phase === 'idle') { idleTranslationStatus(context); syncTranslationToggle(context); }
  } catch {
    if (activeTranslation === context && context.phase === 'idle') context.status.textContent = '번역 모델의 준비 상태를 확인하지 못했습니다. 번역 버튼으로 다시 시도할 수 있습니다.';
  }
}
function showTranslated(context, translated, fromCache, note = '') {
  [context.title, context.description, context.action].forEach((node, index) => { node.textContent = translated[index]; });
  context.output.hidden = false; context.output.dataset.cache = fromCache ? 'hit' : 'miss';
  context.status.textContent = fromCache ? '이 브라우저에 저장된 한국어 번역을 표시합니다. · 캐시 사용' : '한국어 번역을 완료했습니다.';
  context.phase = 'done'; context.retry.hidden = true;
  translationNote(context, note || (!translationCachePersistent ? '브라우저 저장이 제한되어 이 탭의 메모리 번역을 사용합니다.' : '제목·설명·권고 조치의 원문이 모두 같은 저장 번역입니다.'));
}
function translationErrorMessage(error) {
  if (error?.name === 'NotAllowedError') return '브라우저가 모델 준비를 허용하지 않았습니다. 이 상세 번역을 직접 누르거나 브라우저의 다운로드·사이트 정책을 확인해 주세요.';
  if (error?.name === 'NotSupportedError') return '이 기기에서 영어 → 한국어 번역을 사용할 수 없습니다. 영문 원문을 유지합니다.';
  if (error?.name === 'NetworkError') return '번역 모델 다운로드를 완료하지 못했습니다. 연결을 확인한 뒤 다시 시도해 주세요.';
  if (error?.name === 'QuotaExceededError') return '원문이 브라우저의 번역 입력 한도를 넘었습니다. 원문을 그대로 확인하거나 복사해 주세요.';
  if (error?.name === 'AbortError') return '번역이 중단되었습니다. 원문은 그대로 유지합니다.';
  return '한국어 번역을 완료하지 못했습니다. 원문을 유지합니다. 잠시 후 다시 시도해 주세요.';
}
async function startTranslation(context) {
  if (activeTranslation !== context || !translationEnabled || context.running || !$('vuln-dialog').open) return;
  const cached = translationCache.get(context.key);
  if (cached) {
    translationCache.delete(context.key); translationCache.set(context.key, cached);
    showTranslated(context, cached.translated, true); return;
  }
  if (context.unsupported || context.availability === 'unavailable') { idleTranslationStatus(context); return; }
  if (navigator.userActivation && !navigator.userActivation.isActive) {
    context.phase = 'idle'; context.status.textContent = '자동 번역이 켜져 있습니다. 이 상세 번역을 눌러 모델을 준비해 주세요.'; context.retry.hidden = false; return;
  }
  if (context.source.every((value) => !value.trim())) {
    showTranslated(context, [...context.source], false, '번역할 영문 내용이 없어 원문의 빈 값과 공백을 유지했습니다.'); return;
  }
  const run = ++context.run;
  context.running = true; context.phase = 'preparing'; context.output.hidden = true; context.retry.hidden = true; context.cancel.hidden = false; context.progress.hidden = true;
  context.status.textContent = '브라우저 번역 모델을 준비하고 있습니다. 원문은 아래에서 계속 확인할 수 있습니다.';
  translationNote(context);
  context.controller = new AbortController();
  try {
    // Intentionally no await (including availability) before create: download
    // permission must retain the trusted button's transient user activation.
    const pending = globalThis.Translator.create({
      sourceLanguage: 'en', targetLanguage: 'ko', signal: context.controller.signal,
      monitor(monitor) {
        monitor.addEventListener('downloadprogress', (event) => {
          if (!translationCurrent(context, run) || !['preparing', 'downloading'].includes(context.phase) || !Number.isFinite(event.loaded) || event.loaded < 0 || event.loaded > 1) return;
          context.phase = 'downloading'; context.progress.hidden = false; context.progress.value = event.loaded;
          context.status.textContent = event.loaded === 1 ? '번역 모델 다운로드 완료 · 초기화 중' : `번역 모델 다운로드 ${Math.floor(event.loaded * 100)}%`;
        });
      },
    });
    const translator = await pending;
    if (!translationCurrent(context, run)) { try { translator.destroy(); } catch { /* Already canceled. */ } return; }
    context.translator = translator; context.availability = 'available'; context.phase = 'translating'; context.progress.hidden = true;
    context.status.textContent = '제목·설명·권고 조치를 한국어로 번역하고 있습니다.';
    const translated = [];
    for (const source of context.source) {
      if (!translationCurrent(context, run)) return;
      if (!source.trim()) { translated.push(source); continue; }
      const result = await translator.translate(source, { signal: context.controller.signal });
      if (!translationCurrent(context, run)) return;
      if (typeof result !== 'string' || !result.trim()) throw new TypeError('Invalid translation response');
      translated.push(result);
    }
    const note = cacheTranslation(context, translated);
    showTranslated(context, translated, false, note);
  } catch (error) {
    if (translationCurrent(context, run)) { context.phase = 'error'; context.status.textContent = translationErrorMessage(error); context.retry.hidden = false; }
  } finally {
    if (translationCurrent(context, run)) {
      if (context.translator) { try { context.translator.destroy(); } catch { /* Already released. */ } }
      context.translator = null; context.controller = null; context.running = false; context.cancel.hidden = true; context.progress.hidden = true; syncTranslationToggle(context);
    }
  }
}
async function copyTranslationSource(context) {
  const content = context.source.join('\n\n');
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
    await navigator.clipboard.writeText(content);
    if (activeTranslation === context) translationNote(context, '영문 제목·설명·권고 조치를 복사했습니다.');
  } catch {
    if (activeTranslation !== context) return;
    let area = context.panel.querySelector('#translation-copy-source');
    if (!area) { area = el('textarea', 'translation-copy-source'); area.id = 'translation-copy-source'; area.readOnly = true; area.lang = 'en'; area.setAttribute('aria-label', '복사할 영문 원문'); context.panel.append(area); }
    area.value = content; area.focus(); area.select(); translationNote(context, '클립보드 접근이 제한되어 원문을 선택했습니다. Ctrl+C 또는 기기의 복사 메뉴를 사용해 주세요.');
  }
}
function makeTranslationPanel(item) {
  const panel = el('section', 'translation-panel'); panel.id = 'translation-panel'; panel.setAttribute('aria-labelledby', 'translation-heading');
  const heading = el('div', 'translation-heading'); const h3 = el('h3', null, '한국어 번역'); h3.id = 'translation-heading';
  const context = {
    panel, cveID: typeof item.cveID === 'string' ? item.cveID : '',
    source: ['vulnerabilityName', 'shortDescription', 'requiredAction'].map((key) => typeof item[key] === 'string' ? item[key] : ''),
    run: 0, phase: 'idle', running: false, controller: null, translator: null, availability: null, unsupported: translationSupportReason(),
  };
  context.key = translationKey({ ...context, sourceLanguage: 'en', targetLanguage: 'ko' });
  context.toggle = button('', () => {
    translationEnabled = !translationEnabled; saveTranslationPreference(); syncTranslationToggle(context);
    if (translationEnabled) void startTranslation(context);
    else { stopTranslation(context); context.phase = 'idle'; context.output.hidden = true; idleTranslationStatus(context); translationNote(context, '자동 번역을 껐습니다. 영문 원문은 아래에 그대로 있습니다.'); context.retry.hidden = true; }
  }, 'button small'); context.toggle.id = 'translation-toggle';
  heading.append(h3, context.toggle);
  context.status = el('p', 'translation-status'); context.status.id = 'translation-status'; context.status.setAttribute('role', 'status'); context.status.setAttribute('aria-live', 'polite');
  context.progress = el('progress', 'translation-progress'); context.progress.id = 'translation-progress'; context.progress.max = 1; context.progress.value = 0; context.progress.hidden = true; context.progress.setAttribute('aria-label', '번역 모델 다운로드 진행');
  const controls = el('div', 'translation-actions');
  context.cancel = button('번역 취소', () => { stopTranslation(context); context.phase = 'canceled'; context.status.textContent = '번역을 취소했습니다. 원문은 그대로 유지합니다.'; context.retry.hidden = false; }); context.cancel.id = 'translation-cancel'; context.cancel.hidden = true;
  context.retry = button('이 상세 번역', () => { void startTranslation(context); }); context.retry.id = 'translation-retry'; context.retry.hidden = true;
  const copy = button('원문 복사', () => { void copyTranslationSource(context); }); copy.id = 'translation-copy';
  controls.append(context.cancel, context.retry, copy);
  context.note = el('p', 'translation-note'); context.note.id = 'translation-note';
  context.output = el('div', 'translation-output'); context.output.id = 'translation-output'; context.output.lang = 'ko'; context.output.hidden = true;
  context.output.append(el('p', 'translation-caption', '기계 번역 · 실제 조치는 영문 원문을 함께 확인해 주세요.'));
  for (const [field, title] of [['title', '제목'], ['description', '설명'], ['action', '권고 조치']]) {
    const block = el('section', 'translated-field'); const h4 = el('h4', null, title); const paragraph = el('p'); paragraph.id = `translation-${field}`; paragraph.lang = 'ko'; context[field] = paragraph; block.append(h4, paragraph); context.output.append(block);
  }
  panel.append(heading, context.status, context.progress, controls, context.note, context.output);
  activeTranslation = context; syncTranslationToggle(context); idleTranslationStatus(context); translationNote(context);
  return context;
}
function showVulnerability(item) {
  disposeTranslation();
  text('vuln-detail-title', item.cveID || '취약점 상세');
  const target = $('vuln-detail');
  const ransomware = item.knownRansomwareCampaignUse === 'Known' ? 'Known · 랜섬웨어 활용 확인됨' : item.knownRansomwareCampaignUse === 'Unknown' ? 'Unknown · 활용이 확인되지 않음 (안전 판정이 아님)' : '원천 미제공';
  const translation = makeTranslationPanel(item);
  const originalTitle = el('p', 'detail-title'); appendTermText(originalTitle, item.vulnerabilityName || item.product || '제목 미제공'); originalTitle.lang = 'en'; originalTitle.id = 'original-title';
  target.replaceChildren(translation.panel, el('p', 'original-label', '영문 원문'), originalTitle, detailList([
    ['제조사', item.vendorProject], ['제품', item.product], ['원문 등재일', item.dateAdded], ['참고 조치기한', item.dueDate], ['랜섬웨어 활용', ransomware], ['CWE', Array.isArray(item.cwes) && item.cwes.length ? item.cwes.join(', ') : '원천 미제공'],
  ]));
  for (const [id, title, value] of [['original-description', '설명', item.shortDescription], ['original-action', '권고 조치', item.requiredAction]]) { const section = el('section', 'detail-block'); const paragraph = el('p'); appendTermText(paragraph, value || '원천 미제공'); paragraph.lang = typeof value === 'string' && value ? 'en' : 'ko'; paragraph.id = id; section.append(el('h3', null, title), paragraph); target.append(section); }
  const notes = el('section', 'detail-block'); notes.append(el('h3', null, '원문 참고'), linkedNotes(item.notes)); target.append(notes, el('p', 'inline-note', '조치기한은 CISA 카탈로그의 참고 기한입니다. 모든 사용자에게 적용되는 만료일이나 취약점 발견 시각이 아닙니다.'));
  const links = el('p', 'detail-links'); links.append(link('https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'CISA 카탈로그'));
  if (/^CVE-\d{4}-\d{4,}$/i.test(item.cveID || '')) links.append(link(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cveID)}`, 'NVD 상세'));
  target.append(links); if (!$('vuln-dialog').open) $('vuln-dialog').showModal();
  if (translationEnabled) void startTranslation(translation);
  void inspectTranslationAvailability(translation);
}

function collectSnapshotChoices(state) {
  for (const row of state.daily) knownSnapshots.set(row.snapshot_id, { date: row.record_date, fetched: row.fetched_at });
  for (const attempt of state.attempts) if (attempt.success && Number.isSafeInteger(attempt.snapshot_id)) knownSnapshots.set(attempt.snapshot_id, { date: knownSnapshots.get(attempt.snapshot_id)?.date || null, fetched: attempt.fetched_at });
  const fragment = document.createDocumentFragment();
  for (const [id, meta] of [...knownSnapshots].sort((a, b) => b[0] - a[0])) { const option = el('option'); option.value = id; option.label = `#${id} · ${meta.date || timeText(meta.fetched)}`; fragment.append(option); }
  $('snapshot-choices').replaceChildren(fragment); updateCompareButton();
}
function renderAttempts(rows) {
  if (!rows.length) { emptyRow($('attempt-list'), 3, '아직 수집 시도가 없습니다.'); return; }
  const fragment = document.createDocumentFragment();
  for (const row of rows) {
    const tr = el('tr'); const status = el('span', row.success ? 'pill success' : 'pill error', row.success ? '성공' : ERRORS[row.error_code] || '실패');
    const description = row.success && row.snapshot_id ? button(`당시 스냅샷 #${row.snapshot_id}`, () => navigateSnapshot(row.snapshot_id)) : el('span', null, '마지막 정상값과 일일 기록을 유지합니다.');
    tr.append(tableCell('시도 시각 · KST', timeText(row.fetched_at)), tableCell('결과', status), tableCell('기록 · 설명', description)); fragment.append(tr);
  }
  $('attempt-list').replaceChildren(fragment);
}
function snapshotID(value) { const input = String(value).trim(); return /^[1-9]\d{0,11}$/.test(input) && Number.isSafeInteger(Number(input)) ? Number(input) : null; }
function navigateSnapshot(id) {
  const hash = `#snapshot=${id}`;
  if (location.hash === hash) void openSnapshot(id); else location.hash = hash;
}
function renderVersions() {
  const target = $('records-versions'); const fragment = document.createDocumentFragment();
  const entries = [...knownSnapshots].sort((a, b) => String(b[1].fetched).localeCompare(String(a[1].fetched))).slice(0, 50);
  for (const [id, meta] of entries) {
    const row = el('div', 'version-item'); row.setAttribute('aria-current', String(selectedSnapshotId === id));
    const description = el('div'); description.append(el('p', null, `스냅샷 #${id}`), el('small', null, `${meta.date ? `${meta.date} · ` : ''}${timeText(meta.fetched)}`));
    row.append(description, button('열기', () => navigateSnapshot(id))); fragment.append(row);
  }
  if (entries.length) target.replaceChildren(fragment); else target.replaceChildren(el('p', 'empty-state', '정상 수집 후 저장 버전을 확인할 수 있습니다. 예전 스냅샷은 번호로 직접 열 수 있습니다.'));
}
async function fetchSnapshot(id) {
  if (snapshots.has(id)) return snapshots.get(id);
  const data = await request(`/api/snapshots/${id}`);
  if (data.id !== id || !data.reading || !Number.isFinite(data.reading.normalized_value)) throw new Error('스냅샷 응답을 확인할 수 없습니다.');
  snapshots.set(id, data); knownSnapshots.set(id, { date: data.reading.record_date, fetched: data.reading.fetched_at });
  if (live) collectSnapshotChoices(live);
  return data;
}
async function openSnapshot(id) {
  const serial = ++snapshotRequest;
  text('selected-record-note', `스냅샷 #${id}를 불러오고 있습니다.`);
  $('raw-download-btn').disabled = true;
  try {
    const data = await fetchSnapshot(id);
    if (serial !== snapshotRequest) return;
    selectedSnapshotId = id; $('snapshot-id').value = id;
    text('selected-record-note', `스냅샷 #${id} · ${data.reading.record_date} · 수집 당시 불변 기록`);
    const reading = data.reading;
    $('snapshot-detail').replaceChildren(el('h3', null, `스냅샷 #${id}`), detailList([
      ['신호', reading.signal_id], ['정규화값', `${valueText(reading.normalized_value)} ${reading.unit}`], ['기록일 · KST', reading.record_date],
      ['앞선 저장일 대비', data.delta === null ? '비교 대기' : `${deltaText(data.delta)} ${reading.unit} · 기준 ${data.previous_date}`],
      ['원천', link(reading.source_url, reading.source_name)], ['원천 게시 시각', timeText(reading.source_time)], ['성공 조회 시각', timeText(reading.fetched_at)],
      ['원문 버전', data.catalog_version || '원천 미제공'], ['원문 항목 수', valueText(data.raw_count)], ['원문 SHA-256', data.raw_sha256],
    ]), el('p', 'inline-note', '이 번호는 앱 내부 스냅샷입니다. 플랫폼의 t04_day 영수증 번호가 아닙니다. 주소를 저장하면 같은 수집본을 다시 열 수 있습니다.'));
    $('snapshot-detail').append(snapshotMatchValues(data));
    $('snapshot-detail').hidden = false; $('raw-download-btn').disabled = false; renderVersions();
  } catch (error) { if (serial === snapshotRequest) { text('selected-record-note', error.message); toast(error.message, true); } }
}
function snapshotMatchValues(snapshot) {
  const reading = snapshot.reading;
  const payload = {
    source_url: reading.source_url,
    source_observed_at: reading.source_time,
    normalized_value: reading.normalized_value,
    unit: reading.unit,
  };
  const payloadText = JSON.stringify(payload, null, 2);
  const section = el('section', 'snapshot-match'); section.setAttribute('aria-labelledby', 'snapshot-match-heading');
  const heading = el('h4', null, '수집 당시 대조값'); heading.id = 'snapshot-match-heading';
  const explanation = el('p', 'small-note', 'source_observed_at은 이 수집본의 source_time, 즉 원천 게시 시각(카탈로그 배포 시각)입니다. 원문 ISO 시각과 소수초를 그대로 표시하고, 원천 미제공 값은 null로 유지합니다.');
  const pre = el('pre', 'snapshot-match-values', payloadText); pre.id = 'snapshot-match-values'; pre.setAttribute('aria-label', '선택한 수집본의 원천 URL·원천 게시 시각·정규화값·단위');
  const status = el('p', 'small-note', '선택한 스냅샷의 수집 당시 값입니다. 플랫폼의 봉인 영수증을 생성하거나 내보내는 기능이 아닙니다.'); status.id = 'snapshot-copy-status'; status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');
  const fallback = el('textarea', 'snapshot-copy-fallback'); fallback.id = 'snapshot-copy-fallback'; fallback.readOnly = true; fallback.hidden = true; fallback.setAttribute('aria-label', '복사할 수집 당시 대조값');
  const copy = button('대조값 복사', async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(payloadText);
      if (selectedSnapshotId === snapshot.id && section.isConnected) status.textContent = `스냅샷 #${snapshot.id}의 대조값 네 개를 복사했습니다. 플랫폼 영수증은 별도로 수집·봉인해야 합니다.`;
    } catch {
      if (selectedSnapshotId !== snapshot.id || !section.isConnected) return;
      fallback.value = payloadText; fallback.hidden = false; fallback.focus(); fallback.select();
      status.textContent = '브라우저가 클립보드 복사를 허용하지 않아 대조값을 선택했습니다. Ctrl+C 또는 기기의 복사 메뉴를 사용해 주세요. 영수증을 만든 것은 아닙니다.';
    }
  }); copy.id = 'snapshot-copy-values';
  section.append(heading, explanation, pre, copy, status, fallback);
  return section;
}
function updateCompareButton() { $('compare-btn').disabled = !snapshotID($('comparison-a').value) || !snapshotID($('comparison-b').value); }
async function compareSnapshots() {
  const a = snapshotID($('comparison-a').value); const b = snapshotID($('comparison-b').value);
  if (!a || !b || a === b) { toast('서로 다른 두 스냅샷 번호를 입력해 주세요.', true); return; }
  const serial = ++comparisonRequest; $('compare-btn').disabled = true;
  try {
    const items = await Promise.all([fetchSnapshot(a), fetchSnapshot(b)]);
    if (serial !== comparisonRequest) return;
    if (items[0].reading.signal_id !== items[1].reading.signal_id || items[0].reading.unit !== items[1].reading.unit) throw new Error('같은 신호와 같은 단위의 스냅샷만 비교할 수 있습니다.');
    if (items[0].reading.record_date === items[1].reading.record_date) throw new Error('날짜 간 변화는 서로 다른 기록일의 스냅샷으로 비교해 주세요. 같은 날 버전은 개별 스냅샷에서 확인할 수 있습니다.');
    items.sort((left, right) => Date.parse(left.reading.fetched_at) - Date.parse(right.reading.fetched_at));
    const cards = el('div', 'comparison-cards');
    for (const [index, snapshot] of items.entries()) {
      const card = el('article', 'comparison-card'); const r = snapshot.reading;
      card.append(el('h3', null, `${index === 0 ? '이전' : '이후'} · 스냅샷 #${snapshot.id}`), el('strong', null, `${valueText(r.normalized_value)} ${r.unit}`), el('p', null, `기록일 ${r.record_date}`), el('p', null, `조회 ${timeText(r.fetched_at)}`), el('p', null, `원천 게시 ${timeText(r.source_time)}`), button('이 기록 열기', () => navigateSnapshot(snapshot.id))); cards.append(card);
    }
    const delta = items[1].reading.normalized_value - items[0].reading.normalized_value;
    $('snapshot-comparison').replaceChildren(cards, el('p', 'comparison-delta', `${items[0].reading.record_date} → ${items[1].reading.record_date} 변화 ${deltaText(delta)} ${items[0].reading.unit}`), el('p', 'inline-note', '선택한 두 수집본의 차이입니다. 등재 추가 건수나 실제 공격 건수를 뜻하지 않습니다.'));
    renderVersions();
  } catch (error) { if (serial === comparisonRequest) { $('snapshot-comparison').replaceChildren(el('p', 'request-error', error.message)); toast(error.message, true); } }
  finally { if (serial === comparisonRequest) updateCompareButton(); }
}

function latestSnapshotId() { return live?.daily?.at(-1)?.snapshot_id || null; }
function recentSnapshotIds() {
  return [...knownSnapshots].sort((a, b) => Date.parse(b[1].fetched) - Date.parse(a[1].fetched) || b[0] - a[0]).map(([id]) => id);
}
function updateComparisonDefaults() {
  const ids = recentSnapshotIds();
  if (ids.length < 2) { if (!changesLoaded) text('changes-context', '비교 대기 · 실제 정상 수집본이 두 개 필요합니다.'); return; }
  if (!$('changes-before').value && !$('changes-after').value) { $('changes-before').value = ids[1]; $('changes-after').value = ids[0]; }
  if (currentView === 'changes' && !changesLoaded && !changesLoading) void loadChanges(1);
}
function changeCounts(summary) {
  const fragment = document.createDocumentFragment();
  for (const [kind, label] of [['added', '추가'], ['modified', '수정'], ['removed', '목록 제외']]) { const block = el('div', 'change-count'); block.dataset.kind = kind; block.append(el('strong', null, valueText(summary[kind])), el('span', null, label)); fragment.append(block); }
  return fragment;
}
async function refreshOverviewChanges() {
  const ids = recentSnapshotIds();
  if (ids.length < 2) { text('overview-changes-note', '비교 대기 · 정상 수집본이 두 개 필요합니다.'); return; }
  const key = `${ids[1]}:${ids[0]}`;
  if (overviewChangeKey === key) return;
  overviewChangeKey = key;
  try {
    const data = await request(`/api/changes?before=${ids[1]}&after=${ids[0]}&limit=1`);
    if (overviewChangeKey !== key) return;
    $('overview-change-counts').replaceChildren(changeCounts(data.summary));
    text('overview-changes-note', `스냅샷 #${data.before.id} → #${data.after.id} · ${timeText(data.after.reading.fetched_at)}`);
  } catch (error) { if (overviewChangeKey === key) { overviewChangeKey = ''; text('overview-changes-note', '변경 비교를 불러오지 못했습니다. 변경 비교에서 다시 시도해 주세요.'); } }
}
async function loadChanges(page = 1) {
  const before = snapshotID($('changes-before').value); const after = snapshotID($('changes-after').value);
  if (!before || !after || before === after) { toast('서로 다른 두 스냅샷 번호를 입력해 주세요.', true); return; }
  const serial = ++changesRequest; changesController?.abort(); changesController = new AbortController();
  changesLoading = true;
  const query = new URLSearchParams({ before: String(before), after: String(after), kind: $('changes-kind').value, q: $('changes-search').value.trim(), page: String(page), limit: '20' });
  $('changes-run').disabled = true; $('changes-prev').disabled = true; $('changes-next').disabled = true;
  try {
    const data = await request(`/api/changes?${query}`, undefined, changesController.signal);
    if (serial !== changesRequest) return;
    changesLoaded = true; changesPage = data.page; changesPages = data.pages;
    $('changes-summary').replaceChildren(changeCounts(data.summary));
    text('changes-context', `#${data.before.id} ${timeText(data.before.reading.fetched_at)} → #${data.after.id} ${timeText(data.after.reading.fetched_at)}${data.order_swapped ? ' · 조회 시각 순으로 입력 순서를 정렬했습니다.' : ''} · 전체 ${valueText(data.summary.total_before)} → ${valueText(data.summary.total_after)}건`);
    const fragment = document.createDocumentFragment();
    for (const item of data.items) {
      const row = el('tr'); const kind = el('span', `pill ${item.kind}`, { added: '추가', modified: '수정', removed: '목록 제외' }[item.kind]); const actual = item.after || item.before;
      row.append(tableCell('종류', kind), tableCell('CVE', el('strong', 'mono', item.cveID)), tableCell('제품', `${actual.vendorProject} · ${actual.product}`), tableCell('변경 항목', item.kind === 'modified' ? item.changed_fields.map(fieldLabel).join(', ') : item.kind === 'added' ? '이전 수집본에 없던 항목' : '이후 수집본에 없는 항목'), tableCell('상세', button('변경 보기', () => showChangeDetail(item, data)))); fragment.append(row);
    }
    if (data.items.length) $('changes-list').replaceChildren(fragment); else emptyRow($('changes-list'), 5, data.total === 0 ? '조건에 맞는 변경이 없습니다. 변경이 없다는 것은 취약점 해결 판정이 아닙니다.' : '이 페이지에 표시할 항목이 없습니다.');
    text('changes-page', data.total ? `${data.page} / ${data.pages} 페이지 · ${number.format(data.total)}건` : '변경 0건');
  } catch (error) { if (error.name !== 'AbortError' && serial === changesRequest) { text('changes-context', error.message); toast(error.message, true); } }
  finally { if (serial === changesRequest) { changesLoading = false; $('changes-run').disabled = false; $('changes-prev').disabled = changesPage <= 1; $('changes-next').disabled = changesPage >= changesPages; } }
}
function fieldLabel(key) {
  return ({ vendorProject: '제조사', product: '제품', vulnerabilityName: '취약점명', dateAdded: '원문 등재일', shortDescription: '설명', requiredAction: '권고 조치', dueDate: '참고 조치기한', knownRansomwareCampaignUse: '랜섬웨어 활용', notes: '참고', cwes: 'CWE', forensicTriage: '포렌식 점검' })[key] || key;
}
function sourceField(item, key) { return !item || !Object.hasOwn(item, key) ? '항목 없음' : typeof item[key] === 'string' ? item[key] : JSON.stringify(item[key]); }
function showChangeDetail(item, comparison) {
  text('change-detail-title', `${item.cveID} · ${{ added: '추가', modified: '수정', removed: '목록 제외' }[item.kind]}`);
  const target = $('change-detail'); target.replaceChildren(el('p', 'small-note', `스냅샷 #${comparison.before.id} → #${comparison.after.id} · 실제 저장 원문 비교`));
  const fields = item.kind === 'modified' ? item.changed_fields : [...new Set([...Object.keys(item.before || {}), ...Object.keys(item.after || {})])].filter((key) => key !== 'cveID');
  for (const key of fields) {
    const block = el('section', 'change-field'); const columns = el('div', 'field-comparison');
    for (const [label, value] of [['이전', sourceField(item.before, key)], ['이후', sourceField(item.after, key)]]) { const column = el('div'); column.append(el('strong', null, label), el('p', null, value)); columns.append(column); }
    block.append(el('h3', null, fieldLabel(key)), columns); target.append(block);
  }
  if (item.kind === 'removed') target.append(el('p', 'inline-note', '목록에서 제외됐다는 사실만 보여 줍니다. 취약점 해결이나 안전 여부를 뜻하지 않습니다.'));
  $('change-dialog').showModal();
}
async function fetchCatalog(id) {
  if (catalogs.has(id)) return catalogs.get(id);
  const pending = Promise.all([fetchSnapshot(id), request(`/api/snapshots/${id}/raw`)]).then(([snapshot, raw]) => {
    if (!Array.isArray(raw.vulnerabilities) || raw.count !== raw.vulnerabilities.length || snapshot.reading.normalized_value !== raw.count) throw new Error('저장 원문과 정규화값을 대조하지 못했습니다. 현재 선택을 유지합니다.');
    const items = new Map(); for (const item of raw.vulnerabilities) { if (typeof item.cveID !== 'string' || items.has(item.cveID)) throw new Error('원문의 CVE 식별자를 확인하지 못했습니다.'); items.set(item.cveID, item); }
    return { snapshot, items };
  }).catch((error) => { catalogs.delete(id); throw error; });
  catalogs.set(id, pending); while (catalogs.size > 5) catalogs.delete(catalogs.keys().next().value);
  return pending;
}
function fold(value) { return String(value).toLowerCase().replaceAll('ß', 'ss').replaceAll('ς', 'σ'); }
function validWatchSettings(value) {
  return value && value.version === 1 && Array.isArray(value.keywords) && value.keywords.length <= 20 &&
    value.keywords.every((word) => typeof word === 'string' && word.trim() === word && word.length > 0 && [...word].length <= 80) &&
    new Set(value.keywords.map(fold)).size === value.keywords.length && (value.baselineSnapshotId === null || (Number.isSafeInteger(value.baselineSnapshotId) && value.baselineSnapshotId > 0));
}
function loadWatchSettings() {
  try { const raw = localStorage.getItem(WATCH_KEY); if (!raw) return; const data = JSON.parse(raw); if (!validWatchSettings(data)) throw new Error('Invalid watch settings'); watchSettings = data; }
  catch { watchStorageMessage = '저장된 관심 설정을 읽지 못해 빈 설정으로 시작했습니다. 기존 수집 자료는 바뀌지 않습니다.'; }
}
function saveWatchSettings(candidate) {
  try { localStorage.setItem(WATCH_KEY, JSON.stringify(candidate)); watchStorageMessage = ''; }
  catch { watchStorageMessage = '브라우저 저장이 제한되어 변경은 이 탭에서만 유지합니다. 새로고침하면 이전 설정이 보일 수 있습니다.'; }
  watchSettings = candidate; watchLastSignature = ''; watchVisible = 50;
  renderWatchKeywords(); void refreshWatch(true);
}
function setWatchEditing(value) {
  watchEditing = value;
  $('watch-keyword').disabled = value;
  $('watch-form').querySelector('button[type="submit"]').disabled = value;
  for (const node of document.querySelectorAll('.keyword-remove')) node.disabled = value;
  $('watch-ack').disabled = value || !watchLatest || watchNewIds.size === 0;
}
async function applyWatchEdit(keywords, confirmation = false) {
  const revision = ++watchEditRevision; const id = latestSnapshotId(); setWatchEditing(true);
  text('watch-storage-note', id ? '현재 수집본의 저장 원문을 대조하고 있습니다. 완료 전에는 기존 관심 설정을 유지합니다.' : '첫 정상 수집 전이므로 비교 기준은 대기 상태로 저장합니다.');
  try {
    if (id) await fetchCatalog(id);
    if (revision !== watchEditRevision) return false;
    if (id !== latestSnapshotId()) throw new Error('확인 중 최신 수집본이 변경됐습니다. 기존 설정은 유지합니다. 다시 시도해 주세요.');
    saveWatchSettings({ version: 1, keywords: [...keywords], baselineSnapshotId: keywords.length ? id : null });
    if (confirmation) toast('현재 수집본까지 확인한 것으로 기록했습니다.');
    return true;
  } catch (error) {
    if (revision === watchEditRevision) { text('watch-storage-note', `${error.message} 관심 키워드와 확인 기준은 이전 상태로 유지했습니다.`); toast('원문을 대조하지 못해 관심 설정을 변경하지 않았습니다.', true); }
    return false;
  } finally { if (revision === watchEditRevision) setWatchEditing(false); }
}
function resetWatchBaseline(keywords) { return applyWatchEdit(keywords); }
function clearWatchSettings() {
  // Explicit local reset supersedes every pending edit, including a late raw GET.
  watchEditRevision += 1; setWatchEditing(false);
  saveWatchSettings({ version: 1, keywords: [], baselineSnapshotId: null });
  toast('관심 설정을 초기화했습니다. 실제 수집 기록은 유지합니다.');
}
function renderWatchKeywords() {
  text('watch-keyword-count', `${watchSettings.keywords.length} / 20`);
  text('watch-storage-note', watchStorageMessage || '관심 설정은 이 브라우저에만 저장하며 서버로 보내지 않습니다. 키워드를 편집하면 현재 수집본을 새 기준으로 시작합니다.');
  const fragment = document.createDocumentFragment();
  for (const word of watchSettings.keywords) { const chip = el('span', 'keyword-chip'); const remove = button('삭제', () => { void resetWatchBaseline(watchSettings.keywords.filter((value) => value !== word)); }, 'keyword-remove'); remove.setAttribute('aria-label', `${word} 관심 키워드 삭제`); chip.append(el('span', null, word), remove); fragment.append(chip); }
  $('watch-keywords').replaceChildren(fragment); $('watch-clear').disabled = !watchSettings.keywords.length;
  setWatchEditing(watchEditing);
}
async function addWatchKeyword() {
  const keyword = $('watch-keyword').value.trim();
  if (!keyword || [...keyword].length > 80) { toast('키워드를 1~80자로 입력해 주세요.', true); return; }
  if (watchSettings.keywords.some((word) => fold(word) === fold(keyword))) { toast('이미 등록한 키워드입니다.', true); return; }
  if (watchSettings.keywords.length >= 20) { toast('관심 키워드는 최대 20개까지 등록할 수 있습니다.', true); return; }
  if (await resetWatchBaseline([...watchSettings.keywords, keyword])) $('watch-keyword').value = '';
}
function matchingKeywords(item) { return watchSettings.keywords.filter((word) => [item.vendorProject, item.product, item.vulnerabilityName].some((value) => fold(value || '').includes(fold(word)))); }
function renderWatchMatches() {
  const fragment = document.createDocumentFragment();
  for (const item of watchCurrentMatches.slice(0, watchVisible)) {
    const row = el('article', 'watch-row'); const description = el('div'); const title = el('h3', null, item.cveID); if (watchNewIds.has(item.cveID)) title.append(el('span', 'pill added', '새 항목'));
    description.append(title, el('p', null, `${item.vendorProject} · ${item.product}`), el('p', null, `일치 키워드 ${matchingKeywords(item).join(', ')}`)); row.append(description, makeVulnButton(item)); fragment.append(row);
  }
  if (!watchCurrentMatches.length) fragment.append(el('p', 'empty-state', watchSettings.keywords.length ? '일치하는 취약점이 없습니다.' : '먼저 관심 키워드를 등록해 주세요.'));
  else if (watchCurrentMatches.length > watchVisible) fragment.append(button(`더 보기 · ${watchVisible} / ${watchCurrentMatches.length}건`, () => { watchVisible += 50; renderWatchMatches(); }, 'button watch-more'));
  $('watch-matches').replaceChildren(fragment);
}
async function refreshWatch(force = false) {
  const id = latestSnapshotId(); const signature = JSON.stringify([id, watchSettings]);
  if (!force && signature === watchLastSignature) return;
  watchLastSignature = signature; const serial = ++watchRequest;
  if (!watchSettings.keywords.length) {
    watchCurrentMatches = []; watchNewIds = new Set(); watchLatest = null; renderWatchMatches(); text('watch-new-count', '새 항목 —'); $('watch-nav-count').hidden = true; $('watch-ack').disabled = true;
    $('overview-watch').replaceChildren(el('p', 'empty-state', '관심 키워드를 등록하면 새로 추가된 일치 항목을 확인할 수 있습니다.')); return;
  }
  if (!id) { text('watch-matches-note', '첫 정상 수집을 기다리고 있습니다.'); text('watch-baseline-note', '현재 수집본이 없어 기준 대기 중입니다.'); return; }
  watchLatest = null; $('watch-ack').disabled = true;
  text('watch-matches-note', '전체 저장 카탈로그를 확인하고 있습니다.');
  try {
    const latest = await fetchCatalog(id);
    if (serial !== watchRequest) return;
    if (!watchSettings.baselineSnapshotId) { if (!watchEditing) saveWatchSettings({ ...watchSettings, baselineSnapshotId: id }); return; }
    const baseline = watchSettings.baselineSnapshotId === id ? latest : await fetchCatalog(watchSettings.baselineSnapshotId);
    if (serial !== watchRequest) return;
    watchLatest = latest;
    watchCurrentMatches = [...latest.items.values()].filter((item) => matchingKeywords(item).length).sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || a.cveID.localeCompare(b.cveID));
    const latestTime = Date.parse(latest.snapshot.reading.fetched_at); const baselineTime = Date.parse(baseline.snapshot.reading.fetched_at);
    const newer = latestTime > baselineTime || (latestTime === baselineTime && latest.snapshot.id > baseline.snapshot.id);
    watchNewIds = new Set(newer ? watchCurrentMatches.filter((item) => !baseline.items.has(item.cveID)).map((item) => item.cveID) : []);
    text('watch-matches-note', `스냅샷 #${id} 전체 ${number.format(latest.items.size)}건 중 ${number.format(watchCurrentMatches.length)}건 일치 · ${timeText(latest.snapshot.reading.fetched_at)}`);
    text('watch-new-count', `새 항목 ${watchNewIds.size}건`); text('watch-baseline-note', `확인 기준 스냅샷 #${baseline.snapshot.id} · ${timeText(baseline.snapshot.reading.fetched_at)}`);
    text('watch-nav-count', String(watchNewIds.size)); $('watch-nav-count').hidden = watchNewIds.size === 0; $('watch-ack').disabled = watchEditing || watchNewIds.size === 0;
    $('overview-watch').replaceChildren(el('strong', null, `${number.format(watchNewIds.size)}건`), el('p', null, `확인 기준 이후 목록에 추가된 일치 항목 · 현재 전체 일치 ${number.format(watchCurrentMatches.length)}건`)); renderWatchMatches();
  } catch (error) { if (serial === watchRequest) { watchLastSignature = ''; text('watch-matches-note', error.message); $('watch-ack').disabled = true; toast(error.message, true); } }
}
function syncReportSelection() {
  text('report-count', `${reportItems.size} / 100`); text('report-inline-count', String(reportItems.size));
  for (const id of ['report-clear', 'report-csv', 'report-print']) $(id).disabled = !reportItems.size || reportSelecting;
  $('report-use-current').disabled = !listedSnapshotId || reportSelecting;
  text('report-list-note', reportSnapshot ? `보고서 기준 스냅샷 #${reportSnapshot.id}${listedSnapshotId && listedSnapshotId !== reportSnapshot.id ? ' · 현재 목록은 다른 버전입니다. 새 보고서는 명시적으로 시작해 주세요.' : ' · CVE별로 선택합니다.'}` : '각 CVE 앞의 체크박스로 보고서에 담습니다. 최대 100개이며 전체 자동 선택은 하지 않습니다.');
  for (const check of document.querySelectorAll('[data-report-cve]')) {
    const same = !reportSnapshot || reportSnapshot.id === Number(check.dataset.reportSnapshot);
    check.disabled = reportSelecting || !snapshotID(check.dataset.reportSnapshot) || !same; check.checked = same && reportItems.has(check.dataset.reportCve);
  }
}
async function selectReportItem(displayedItem, id, checkbox) {
  if (!checkbox.checked) { reportItems.delete(displayedItem.cveID); renderReport(); syncReportSelection(); return; }
  if (reportSelecting || !id || (reportSnapshot && reportSnapshot.id !== id)) { checkbox.checked = false; return; }
  if (reportItems.size >= 100) { checkbox.checked = false; toast('보고서는 최대 100개 CVE까지 선택할 수 있습니다.', true); return; }
  reportSelecting = true; syncReportSelection();
  try {
    const catalog = await fetchCatalog(id); const original = catalog.items.get(displayedItem.cveID);
    if (!original || canonicalJSON(original) !== canonicalJSON(displayedItem)) throw new Error('목록과 저장 원문이 일치하지 않아 선택하지 않았습니다. 목록을 새로 확인해 주세요.');
    if (reportSnapshot && reportSnapshot.id !== id) throw new Error('보고서 기준 버전이 바뀌었습니다. 다시 선택해 주세요.');
    if (!reportSnapshot) reportSnapshot = structuredClone(catalog.snapshot);
    reportItems.set(original.cveID, structuredClone(original)); renderReport();
  } catch (error) { checkbox.checked = false; toast(error.message, true); }
  finally { reportSelecting = false; syncReportSelection(); }
}
function canonicalJSON(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJSON(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
function resetReport() { reportItems.clear(); reportSnapshot = null; renderReport(); syncReportSelection(); }
function cachedReportTranslation(item) {
  const key = translationKey({ cveID: item.cveID, sourceLanguage: 'en', targetLanguage: 'ko', source: ['vulnerabilityName', 'shortDescription', 'requiredAction'].map((field) => typeof item[field] === 'string' ? item[field] : '') });
  return translationCache.get(key)?.translated || null;
}
function renderReport() {
  const selections = document.createDocumentFragment(); const entries = document.createDocumentFragment();
  for (const item of reportItems.values()) {
    const row = el('div', 'report-selection'); const title = el('div'); title.append(el('p', 'mono', item.cveID), el('small', null, `${item.vendorProject} · ${item.product}`)); row.append(title, button('선택 해제', () => { reportItems.delete(item.cveID); renderReport(); syncReportSelection(); })); selections.append(row);
    const article = el('article', 'report-entry'); article.append(el('h3', null, item.cveID), el('p', null, item.vulnerabilityName));
    article.append(detailList([['제조사 · 제품', `${item.vendorProject} · ${item.product}`], ['원문 등재일', item.dateAdded], ['참고 조치기한', item.dueDate], ['랜섬웨어 활용', item.knownRansomwareCampaignUse === 'Known' ? 'Known · 확인됨' : 'Unknown · 안전 판정 아님'], ['스냅샷', `#${reportSnapshot.id}`], ['원문 버전', reportSnapshot.catalog_version || '미제공'], ['출처 URL', link(reportSnapshot.reading.source_url, reportSnapshot.reading.source_url)], ['원천 게시 시각', timeText(reportSnapshot.reading.source_time)], ['성공 조회 시각', timeText(reportSnapshot.reading.fetched_at)]]));
    for (const [titleText, source] of [['영문 설명', item.shortDescription], ['영문 권고 조치', item.requiredAction]]) { const paragraph = el('p', null, source || '원천 미제공'); paragraph.lang = 'en'; article.append(el('h4', null, titleText), paragraph); }
    const translated = cachedReportTranslation(item);
    if (translated) { article.append(el('h4', null, '저장된 한국어 기계 번역 · 원문과 함께 확인')); for (const value of translated) { const paragraph = el('p', null, value); paragraph.lang = 'ko'; article.append(paragraph); } }
    entries.append(article);
  }
  if (!reportItems.size) { $('report-selections').replaceChildren(el('p', 'empty-state', '선택한 CVE가 없습니다.')); $('report-content').replaceChildren(el('p', 'empty-state', '취약점 목록에서 보고서에 담을 CVE를 직접 선택해 주세요.')); text('report-generated', '선택한 공개 정보와 출처를 함께 기록합니다.'); }
  else { $('report-selections').replaceChildren(selections); $('report-content').replaceChildren(entries); text('report-generated', `스냅샷 #${reportSnapshot.id} 고정 · ${reportItems.size}개 CVE · 성공 조회 ${timeText(reportSnapshot.reading.fetched_at)}`); }
  text('report-note', reportSnapshot ? `선택 당시 스냅샷 #${reportSnapshot.id}를 유지합니다. 새 수집은 기존 선택을 바꾸지 않습니다. 선택 목록은 현재 탭에서 유지합니다.` : '선택 당시 스냅샷을 고정합니다. 이후 수집으로 보고서의 기준이 자동 변경되지 않습니다.');
}
function csvCell(value) {
  let input = String(value ?? '');
  if (/^\s*[=+\-@]/u.test(input) || /^[\t\r\n]/.test(input)) input = `'${input}`;
  return `"${input.replaceAll('"', '""')}"`;
}
function exportReportCSV() {
  if (!reportItems.size || !reportSnapshot) return;
  const columns = ['CVE', '제조사', '제품', '영문 취약점명', '영문 설명', '영문 권고조치', '원문 등재일', '참고 조치기한', '랜섬웨어 활용 확인', 'CWE', '원문 참고', '스냅샷 ID', '원문 버전', '출처 URL', '원천 게시 시각', '성공 조회 시각', '기록일 KST', '한국어 제목(기계번역)', '한국어 설명(기계번역)', '한국어 권고조치(기계번역)'];
  const rows = [columns];
  for (const item of reportItems.values()) { const tr = cachedReportTranslation(item) || ['', '', '']; rows.push([item.cveID, item.vendorProject, item.product, item.vulnerabilityName, item.shortDescription, item.requiredAction, item.dateAdded, item.dueDate, item.knownRansomwareCampaignUse, (item.cwes || []).join(', '), item.notes, reportSnapshot.id, reportSnapshot.catalog_version, reportSnapshot.reading.source_url, reportSnapshot.reading.source_time ?? '', reportSnapshot.reading.fetched_at, reportSnapshot.reading.record_date, ...tr]); }
  const content = '\uFEFF' + rows.map((row) => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
  const url = URL.createObjectURL(new Blob([content], { type: 'text/csv;charset=utf-8' })); const anchor = el('a'); anchor.href = url; anchor.download = `kev-report-snapshot-${reportSnapshot.id}.csv`; document.body.append(anchor); anchor.click(); anchor.remove(); setTimeout(() => URL.revokeObjectURL(url), 5000);
}
function renderGlossary(query = '') {
  const normalized = fold(query.trim()); const fragment = document.createDocumentFragment();
  const found = GLOSSARY.filter((term) => fold([term.term, ...(term.aliases || []), term.meaning].join(' ')).includes(normalized));
  for (const term of found) { const card = el('article', 'glossary-card'); card.append(el('h2', null, term.term), el('p', 'glossary-pronunciation', `${term.pronunciation || ''}${term.name ? ` · ${term.name}` : ''}`), el('p', null, term.meaning), button('뜻과 예시', (event) => showGlossaryTerm(term, event.currentTarget))); fragment.append(card); }
  if (!found.length) fragment.append(el('p', 'empty-state', '검색한 용어가 없습니다. 다른 단어나 약어로 찾아보세요.'));
  $('glossary-list').replaceChildren(fragment);
}
function glossaryDefinition(term) {
  const block = el('div'); block.append(el('p', 'small-note', `${term.pronunciation || ''}${term.name ? ` · ${term.name}` : ''}`), el('p', null, term.meaning));
  if (term.example) block.append(el('h3', null, '이 화면에서 읽는 방법'), el('p', null, term.example));
  if (term.caution) block.append(el('p', 'inline-note', term.caution));
  if (safeURL(term.url)) block.append(link(term.url, term.source_title || '공식 참고 자료'));
  else block.append(el('p', 'small-note', '이 앱에서 사용하는 정의'));
  return block;
}
function showGlossaryTerm(term, trigger) {
  const opened = document.querySelector('dialog[open]');
  if (opened) {
    opened.querySelector('#term-inline-definition')?.remove();
    const definition = el('aside', 'term-definition'); definition.id = 'term-inline-definition'; definition.setAttribute('aria-labelledby', 'term-inline-title');
    const heading = el('h3', null, term.term); heading.id = 'term-inline-title'; heading.tabIndex = -1;
    definition.append(heading, glossaryDefinition(term), button('용어 설명 닫기', () => { definition.remove(); if (trigger?.isConnected) trigger.focus(); }));
    const parent = trigger?.closest('.detail-block') || opened.querySelector('.dialog-body'); parent.append(definition); heading.focus(); return;
  }
  text('glossary-detail-title', term.term); $('glossary-detail').replaceChildren(glossaryDefinition(term)); $('glossary-dialog').showModal();
}
function appendTermText(node, value) {
  const input = String(value); const aliases = GLOSSARY.flatMap((term) => [term.term, ...(term.aliases || [])].filter((alias) => /^[\x20-\x7e]+$/.test(alias) && alias.length >= 3).map((alias) => ({ alias, term }))).sort((a, b) => b.alias.length - a.alias.length);
  if (!aliases.length) { node.textContent = input; return; }
  const escape = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const regex = new RegExp(`(?<![A-Za-z0-9])(?:${aliases.map(({ alias }) => escape(alias)).join('|')})(?![A-Za-z0-9])`, 'gi'); let offset = 0;
  for (const match of input.matchAll(regex)) { node.append(document.createTextNode(input.slice(offset, match.index))); const term = aliases.find(({ alias }) => fold(alias) === fold(match[0])).term; const termButton = button(match[0], (event) => showGlossaryTerm(term, event.currentTarget), 'term-inline'); termButton.dataset.term = term.term; termButton.setAttribute('aria-label', `${match[0]} 뜻 보기`); node.append(termButton); offset = match.index + match[0].length; }
  node.append(document.createTextNode(input.slice(offset)));
}
function getSession() {
  const key = 'kev-monitor:lab-session'; let previous;
  try { previous = localStorage.getItem(key); } catch { /* A memory-only session remains usable. */ }
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(previous || '')) return previous;
  let value;
  if (typeof crypto.randomUUID === 'function') value = crypto.randomUUID();
  else if (typeof crypto.getRandomValues === 'function') {
    const bytes = crypto.getRandomValues(new Uint8Array(16)); bytes[6] = (bytes[6] & 15) | 64; bytes[8] = (bytes[8] & 63) | 128;
    const hex = [...bytes].map((n) => n.toString(16).padStart(2, '0')).join(''); value = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  } else throw new Error('실험 세션을 만들 수 없습니다. HTTPS 또는 localhost에서 열어 주세요.');
  try { localStorage.setItem(key, value); } catch { text('lab-session-note', '브라우저 저장이 제한되어 이 탭에서만 세션을 유지합니다.'); }
  return value;
}
function labPath(path) { return `/api/lab/${path}?session=${encodeURIComponent(labSession)}`; }
function setLabBusy(value) {
  labBusy = value;
  for (const node of document.querySelectorAll('#lab-apply,#lab-reset,#lab-apply-b,#lab-fixture,#lab-failures button')) node.disabled = value || !fixtures.length || !labSession;
  $('lab-retry').disabled = value || !labSession || !lab?.reading || lab.status.freshness !== 'stale';
}
function renderLab(state) {
  lab = state; labRequestFailed = false; stateBanner('lab', state);
  const reading = state.reading;
  text('lab-count', valueText(reading?.normalized_value)); text('lab-unit', reading?.unit || 'pt'); text('lab-delta-unit', reading?.unit || 'pt');
  text('lab-count-note', reading ? `합성 기록일 ${reading.record_date} · 실제 수집 아님` : '아직 합성 정상 값이 없습니다.');
  text('lab-delta', deltaText(state.delta)); text('lab-delta-note', previousNote(state));
  text('lab-source-time', reading ? timeText(reading.source_time) : '—'); text('lab-fetched', reading ? timeText(reading.fetched_at) : '—');
  text('lab-applied', labApplied || '이 세션의 저장 상태'); renderDaily('lab-history', state.daily);
  for (const node of document.querySelectorAll('#lab-failures button')) node.setAttribute('aria-pressed', String(node.dataset.fixture === labApplied));
  renderLabChecks(); setLabBusy(labBusy);
}
function renderLabChecks() {
  const expected = EXPECTED[labApplied];
  if (!expected || !lab) { emptyRow($('lab-checks'), 4, '시험 입력을 적용하면 기대값과 실제 응답을 대조합니다.'); return; }
  const actual = {
    freshness: lab.status.freshness, error_code: lab.status.error_code,
    row_count: lab.daily.length, stored_value: lab.reading?.normalized_value ?? null,
    delta: lab.delta, record_date: lab.reading?.record_date ?? null, source_time: lab.reading?.source_time ?? null,
    same_record_id: anchorAId === null ? undefined : lab.daily.find((r) => r.record_date === '2026-08-24')?.id === anchorAId,
    preserve_last_good: beforeFailure === null ? undefined : JSON.stringify(lab.reading) === JSON.stringify(beforeFailure),
  };
  const labels = { freshness: '신선도', error_code: '오류 분류', row_count: '일일 기록 수', stored_value: '마지막 정상 값', delta: '앞선 저장일 대비', record_date: '합성 기록일', source_time: '원천 시각', same_record_id: 'A → B 같은 날짜 ID 유지', preserve_last_good: '실패 전 정상 값 그대로 유지' };
  const display = (value) => value === undefined ? '비교 근거 없음' : value === null ? 'null · 미제공 / 비교 대기' : typeof value === 'boolean' ? value ? '예' : '아니요' : String(value);
  const fragment = document.createDocumentFragment();
  for (const [key, expectedValue] of Object.entries(expected)) {
    const result = actual[key] === undefined ? null : actual[key] === expectedValue;
    const tr = el('tr'); tr.append(tableCell('항목', labels[key]), tableCell('기대값', display(expectedValue), 'check-value'), tableCell('현재 값', display(actual[key]), 'check-value'), tableCell('대조', result === null ? '미확인' : result ? '일치' : '불일치', result === null ? 'muted' : result ? 'check-match' : 'check-mismatch')); fragment.append(tr);
  }
  $('lab-checks').replaceChildren(fragment);
}
async function labPost(path, body = {}) {
  const state = validState(await request(labPath(path), body), 'synthetic'); renderLab(state); return state;
}
async function replay(id) {
  const state = await labPost('replay', { fixture_id: id });
  if (id === 'T04-NORMAL-D1-A') anchorAId = state.daily.find((row) => row.record_date === '2026-08-24')?.id ?? null;
  return state;
}
async function baseline() {
  anchorAId = null; beforeFailure = null;
  await labPost('reset'); await replay('T04-NORMAL-D1-A'); await replay('T04-NORMAL-D1-B');
}
async function applyFixture(id) {
  if (labBusy || !fixtures.some((item) => item.fixture_id === id)) return;
  setLabBusy(true); stateBanner('lab', lab, true);
  try {
    labApplied = null;
    if (id === 'T04-NORMAL-D1-A') { anchorAId = null; beforeFailure = null; await labPost('reset'); await replay(id); }
    else if (id === 'T04-NORMAL-D1-B') {
      beforeFailure = null;
      if (!anchorAId || !lab?.reading || lab.reading.record_date !== '2026-08-24' || lab.daily.length !== 1) { await labPost('reset'); await replay('T04-NORMAL-D1-A'); }
      await replay(id);
    } else {
      await baseline();
      if (EXPECTED[id]?.preserve_last_good) { beforeFailure = structuredClone(lab.reading); await replay(id); }
      else if (id === 'T04-RECOVER-D2') { beforeFailure = structuredClone(lab.reading); await replay('T04-TIMEOUT'); await labPost('retry'); }
      else await replay(id);
    }
    labApplied = id; renderLab(lab);
    toast('합성 입력을 적용했습니다. 실제 수집 기록은 바뀌지 않습니다.');
  } catch (error) { labRequestFailed = true; showRequestFailure('lab', error.message); toast(error.message, true); }
  finally { setLabBusy(false); }
}
async function retryLab() {
  if (labBusy || !labSession || !lab?.reading || lab.status.freshness !== 'stale') return;
  setLabBusy(true); stateBanner('lab', lab, true);
  try { await labPost('retry'); labApplied = 'T04-RECOVER-D2'; renderLab(lab); toast('합성 복구 입력을 재생했습니다.'); }
  catch (error) { labRequestFailed = true; showRequestFailure('lab', error.message); toast(error.message, true); }
  finally { setLabBusy(false); }
}
async function initializeLab() {
  try {
    labSession = getSession(); text('lab-session-id', labSession);
    const [fixtureData, state] = await Promise.all([request('/api/lab/fixtures'), request(labPath('state'))]);
    fixtures = (fixtureData.fixtures || []).filter((item) => typeof item.fixture_id === 'string' && EXPECTED[item.fixture_id]);
    const options = fixtures.map((fixture) => { const option = el('option', null, `${fixture.fixture_id} · ${fixture.description_ko}`); option.value = fixture.fixture_id; return option; });
    $('lab-fixture').replaceChildren(...options);
    const failures = document.createDocumentFragment();
    for (const [id, label] of FAILURE_FIXTURES) if (fixtures.some((fixture) => fixture.fixture_id === id)) { const node = button(label, () => { void applyFixture(id); }, 'button'); node.dataset.fixture = id; node.setAttribute('aria-pressed', 'false'); failures.append(node); }
    $('lab-failures').replaceChildren(failures); renderLab(validState(state, 'synthetic')); setLabBusy(false);
  } catch (error) { labRequestFailed = true; showRequestFailure('lab', error.message); setLabBusy(false); }
}

function route() {
  const hash = location.hash.slice(1);
  if (hash === 'main-content') return;
  const snapshot = /^snapshot=([1-9]\d{0,11})$/.exec(hash);
  const next = snapshot ? 'records' : Object.hasOwn(VIEWS, hash) ? hash : 'overview';
  currentView = next;
  for (const [key, info] of Object.entries(VIEWS)) { $(`view-${key}`).hidden = key !== next; if (key === next) { text('view-title', info[0]); text('view-description', info[1]); document.title = `${info[0]} · KEV Monitor`; } }
  for (const anchor of document.querySelectorAll('.main-nav a')) { if (anchor.dataset.view === next) anchor.setAttribute('aria-current', 'page'); else anchor.removeAttribute('aria-current'); }
  $('live-toolbar').hidden = next === 'lab'; $('live-status').hidden = next === 'lab';
  if (snapshot) void openSnapshot(Number(snapshot[1]));
  if (next === 'changes') { updateComparisonDefaults(); }
  if (next === 'watch') { renderWatchKeywords(); void refreshWatch(); }
  if (next === 'reports') { renderReport(); syncReportSelection(); }
  if (next === 'glossary') renderGlossary($('glossary-search').value);
}
function syncTheme() {
  const dark = document.documentElement.dataset.theme !== 'light';
  $('theme-toggle').setAttribute('aria-pressed', String(dark)); text('theme-toggle', dark ? '화이트 모드' : '다크 모드');
}
function initialize() {
  loadTranslationSettings();
  loadWatchSettings(); renderWatchKeywords(); renderReport();
  syncTheme();
  $('theme-toggle').addEventListener('click', () => { document.documentElement.dataset.theme = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light'; try { localStorage.setItem('kev-monitor:theme', document.documentElement.dataset.theme); } catch { toast('이 탭에서 테마를 적용했습니다. 브라우저 저장은 제한되어 있습니다.'); } syncTheme(); });
  $('help-button').addEventListener('click', () => $('help-dialog').showModal());
  for (const node of document.querySelectorAll('[data-close]')) node.addEventListener('click', () => $(node.dataset.close).close());
  $('vuln-dialog').addEventListener('cancel', disposeTranslation);
  $('vuln-dialog').addEventListener('close', () => { if (!$('vuln-dialog').open) disposeTranslation(); });
  $('live-refresh').addEventListener('click', () => { void loadLive(true); });
  $('vuln-filter').addEventListener('submit', (event) => { event.preventDefault(); void loadVulnerabilities(1); });
  $('vuln-prev').addEventListener('click', () => { void loadVulnerabilities(Math.max(1, vulnPage - 1)); });
  $('vuln-next').addEventListener('click', () => { void loadVulnerabilities(Math.min(vulnPages, vulnPage + 1)); });
  $('snapshot-open-form').addEventListener('submit', (event) => { event.preventDefault(); const id = snapshotID($('snapshot-id').value); if (id) navigateSnapshot(id); else toast('양의 정수 스냅샷 번호를 입력해 주세요.', true); });
  $('raw-download-btn').addEventListener('click', () => { if (!selectedSnapshotId || $('raw-download-btn').disabled) return; const anchor = el('a'); anchor.href = `/api/snapshots/${selectedSnapshotId}/raw`; anchor.download = `kev-snapshot-${selectedSnapshotId}.json`; document.body.append(anchor); anchor.click(); anchor.remove(); });
  $('comparison-a').addEventListener('input', updateCompareButton); $('comparison-b').addEventListener('input', updateCompareButton);
  $('comparison-form').addEventListener('submit', (event) => { event.preventDefault(); void compareSnapshots(); });
  $('changes-form').addEventListener('submit', (event) => { event.preventDefault(); void loadChanges(1); });
  $('changes-prev').addEventListener('click', () => { void loadChanges(Math.max(1, changesPage - 1)); });
  $('changes-next').addEventListener('click', () => { void loadChanges(Math.min(changesPages, changesPage + 1)); });
  $('watch-form').addEventListener('submit', (event) => { event.preventDefault(); void addWatchKeyword(); });
  $('watch-clear').addEventListener('click', clearWatchSettings);
  $('watch-ack').addEventListener('click', () => { if (watchLatest && !watchEditing) void applyWatchEdit(watchSettings.keywords, true); });
  $('report-clear').addEventListener('click', resetReport);
  $('report-use-current').addEventListener('click', () => { resetReport(); toast('기존 선택을 비웠습니다. 현재 목록에서 새 보고서 항목을 선택해 주세요.'); });
  $('report-csv').addEventListener('click', exportReportCSV);
  $('report-print').addEventListener('click', () => { if (reportItems.size) { renderReport(); window.print(); } });
  $('glossary-form').addEventListener('submit', (event) => { event.preventDefault(); renderGlossary($('glossary-search').value); });
  $('glossary-search').addEventListener('input', () => renderGlossary($('glossary-search').value));
  $('lab-reset').addEventListener('click', () => { void applyFixture('T04-NORMAL-D1-A'); });
  $('lab-apply-b').addEventListener('click', () => { void applyFixture('T04-NORMAL-D1-B'); });
  $('lab-apply').addEventListener('click', () => { void applyFixture($('lab-fixture').value); });
  $('lab-retry').addEventListener('click', () => { void retryLab(); });
  window.addEventListener('hashchange', route); route();
  void loadLive(); void initializeLab();
  // Poll persisted state only: this never starts an external source collection.
  setInterval(() => { if (!document.hidden && !liveBusy) void loadLive(false, true); }, 15000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden && !liveBusy) void loadLive(false, true); });
}
initialize();
