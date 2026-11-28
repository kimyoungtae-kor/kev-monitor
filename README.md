# KEV Monitor

CISA KEV 카탈로그의 취약점과 등재 총수 변화를 확인하는 대시보드입니다. 수집이 실패해도 마지막 정상값을 유지하며, 수집 당시의 원문과 저장값을 다시 확인할 수 있습니다.

## 주요 기능

- 등재 총수·출처·카탈로그 배포 시각·실제 조회 시각과 KST 일별 기록
- CVE·제조사·제품 검색, 랜섬웨어 활용 확인 필터와 상세 정보
- 저장된 두 수집본의 추가·수정·목록 제외 비교
- 브라우저에 저장하는 관심 키워드와 새 일치 항목 표시
- 영문 원문을 유지하는 브라우저 AI 기반 CVE 한국어 번역
- 선택한 CVE의 수집본을 고정한 CSV·인쇄 보고서와 PDF 저장
- 보안 용어사전, 다크·라이트 모드와 반응형 화면
- 실제 수집과 분리된 합성 실패·복구 실험실

화면은 HTML·CSS·JavaScript, 서버는 Python 표준 라이브러리, 영구 저장은 SQLite를 사용합니다. 별도 Python 패키지 설치나 API 키는 필요하지 않습니다.

## 실행

Python 3.12 이상을 설치한 뒤 프로젝트 폴더에서 실행합니다.

```bash
python server.py
```

Windows에서는 `start.cmd`를 실행해도 됩니다. 브라우저에서 [http://127.0.0.1:4184](http://127.0.0.1:4184)를 열고, 종료할 때는 서버 터미널에서 `Ctrl+C`를 누릅니다. HTML 파일을 직접 열면 데이터 API를 사용할 수 없습니다.

기본 설정은 시작 시 한 번 조회하고, 서버가 실행되는 동안 3,600초 간격으로 수집합니다. 자동 수집 없이 직접 조회하려면 다음과 같이 실행합니다.

```bash
python server.py --no-auto
```

## 설정

| 옵션 | 기본값 | 설명 |
| --- | --- | --- |
| `--host` | `127.0.0.1` | 서버가 연결을 받을 주소 |
| `--port` | `4184` | HTTP 포트 |
| `--db` | `data/kev.sqlite3` | SQLite 파일 경로 |
| `--no-auto` | 사용 안 함 | 시작 시 조회와 주기 수집을 끄고 수동 조회만 사용 |
| `--interval` | `3600` | 자동 수집 간격, 초 단위·최소 30초 |

```bash
python server.py --host 127.0.0.1 --port 4185 --db data/kev.sqlite3 --interval 1800
```

전체 옵션은 `python server.py --help`로 확인할 수 있습니다.

## Docker Compose 실행

기존 Nginx 프록시가 사용하는 Docker 네트워크 `pet-curation_pet_internal`에 연결합니다. 프로젝트 폴더에서 실행합니다.

```bash
docker compose -f deploy/compose.yaml config --quiet
docker compose -f deploy/compose.yaml up -d --build
docker compose -f deploy/compose.yaml ps
```

컨테이너 이름은 `kev-monitor-web`, 내부 포트는 `4184`입니다. 기존 프록시에서 상태를 확인할 수 있습니다.

```bash
docker exec pet-curation-proxy-1 \
  wget -q -O - http://kev-monitor-web:4184/healthz
```

정상이면 `ok`가 출력됩니다. 웹 접속은 기존 Nginx의 도메인 설정에서 `http://kev-monitor-web:4184`로 연결합니다. 외부에 앱 포트를 직접 열지 않습니다. 공유 네트워크 이름이 다르면 `PROXY_NETWORK` 환경변수로 지정할 수 있습니다. CISA 조회에는 별도의 발신용 bridge 네트워크를 함께 사용합니다.

SQLite는 `kev-monitor-data` 볼륨의 `/data/kev.sqlite3`에 저장합니다. 컨테이너를 다시 만들거나 이미지를 재빌드해도 볼륨은 유지됩니다. `docker compose down -v`처럼 볼륨까지 삭제하면 DB도 사라집니다. 기존 로컬 `data/`의 기록은 자동으로 옮겨지지 않으므로 이어 쓸 기록이 있으면 별도로 이전해야 합니다.

코드를 갱신한 뒤에는 다시 빌드해 적용합니다.

```bash
git pull --ff-only
docker compose -f deploy/compose.yaml up -d --build
docker compose -f deploy/compose.yaml logs --tail=50
```

Docker 이미지는 실행 코드·화면·공식 합성 자료만 포함하며 로컬 DB·환경값·개발 기록은 빌드에서 제외합니다.

## 저장과 보고서

일별 기록과 수집 원문·정규화 스냅샷은 SQLite에 보관되며 서버를 재시작해도 유지됩니다. 같은 KST 날짜의 일별 행은 갱신하고, 각 성공 수집본은 별도 보존합니다. `수집 기록`에서 이전 버전과 정확한 원천 시각·값·단위를 확인할 수 있습니다.

기본 데이터 폴더와 DB 파일은 Git에 포함하지 않습니다. 다른 PC나 서버로 옮길 때는 서버를 종료한 뒤 소스와 별도로 데이터를 백업합니다. 관심 키워드·번역 설정·번역 캐시는 브라우저에 저장되며 관심 키워드는 서버로 전송하지 않습니다.

취약점 목록의 체크박스로 CVE를 선택한 뒤 `보고서`에서 CSV 또는 인쇄를 실행합니다. 인쇄 창의 PDF 저장도 사용할 수 있습니다. 보고서는 선택 당시의 수집본을 유지하며 관심 키워드는 포함하지 않습니다. 한국어는 같은 원문으로 이미 저장된 번역이 있을 때만 함께 넣습니다.

## 브라우저 AI 한국어 번역

CVE 상세에서 `한국어 자동 번역 켜기`를 누르면 제목·설명·권고 조치를 번역합니다. 지원되는 데스크톱 Chrome의 내장 Translator를 사용하며, 첫 사용에는 언어팩 다운로드가 필요할 수 있습니다. 별도 번역 API 키나 클라우드 번역 호출은 추가하지 않습니다.

HTTPS 또는 localhost·127.0.0.1 환경이 필요합니다. 모바일·미지원 브라우저에서는 영문 원문을 확인할 수 있습니다. 번역문은 원문과 함께 표시하며 실제 수집 DB나 원문 스냅샷을 변경하지 않습니다.

## 데이터 출처와 해석

[CISA KEV 공식 저장소](https://github.com/cisagov/kev-data)의 [공개 JSON](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json)을 사용합니다. 데이터의 CC0 안내는 원본 저장소에서 확인할 수 있습니다. CISA가 제작하거나 보증하는 서비스는 아닙니다.

`dateReleased`는 카탈로그 배포 시각이며 `dateAdded`는 원문 등재일입니다. 총수 변화는 일일 신규 취약점 수나 공격 발생 횟수와 다릅니다. 앞선 저장 날짜가 없으면 비교 대기, 정상 조회 후 값이 같으면 변화 0으로 표시합니다. 목록 제외와 랜섬웨어 활용의 `Unknown`은 해결·안전 판정이 아닙니다. 이 도구는 실제 설치 환경을 스캔하지 않습니다.

## 백엔드 검사

프로젝트 폴더에서 실행합니다.

```bash
python -m unittest -v test_backend test_scheduler test_features
```
