# Sard: PCAP 포렌식 & JA4 TLS 핑거프린팅

[English](README.md) · [라이선스](LICENSE)

Sard는 순수 Go 표준 라이브러리만으로 구현된 TLS 세션 분석기, JA4 네트워크 핑거프린팅 엔진 및 포렌식 도구입니다. 외부 의존성 없이 패킷 캡처(PCAP/PCAPNG)를 파일 또는 파이프(`tcpdump -U -w - | sard -r -`)로 읽어 클라이언트 암호화 핑거프린트를 추출하고, 패킷 도착 지터 계산, DGA 섀넌 엔트로피 평가를 통해 이상 징후 및 악성 트래픽을 식별합니다.

## 아키텍처 개요

```
                  +-----------------------------------+
                  |   PCAP 파일 / 표준 입력 (tcpdump) |
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |       베어메탈 PCAP 리더          |
                  |  (Ethernet, 802.1Q VLAN, SLL 지원)|
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |     IP 패킷 분석 & TCP 스트림     |
                  |      제로 카피 헤더 슬라이싱      |
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |    TLS ClientHello 고속 파서      |
                  |  - RFC 8701 GREASE 필터링         |
                  |  - 암호화 스위트 & 확장 정렬      |
                  |  - SNI, ALPN, 지원 곡선 추출      |
                  +-----------------+-----------------+
                                    |
                                    v
                  +-----------------------------------+
                  |      JA4 핑거프린팅 엔진          |
                  |       t13d1516h2_..._...          |
                  +-----------------+-----------------+
                                    |
                                    v
     +------------------------------+------------------------------+
     |                                                             |
     v                                                             v
+----+-----------------------------+  +----------------------------+----+
| 프로시저 A: 고속 스트리밍        |  | 프로시저 B: 정밀 포렌식 감사    |
| (--mode=fast)                    |  | (--mode=deep)                   |
| 제로 복사 스트리밍 파싱          |  | 5-튜플 상태 기반 세션 재조합    |
| 초당 약 20만 ClientHello 처리    |  | 패킷 지터 및 도착 간격 분석     |
| 원시 JA4 해시 즉시 추출          |  | DGA 도메인 섀넌 엔트로피 평가   |
| 표준 출력 / NDJSON 전송          |  | 휴리스틱 위협 점수 산출         |
+----------------------------------+  +---------------------------------+
```

## 듀얼 운영 프로시저

### 1. 고속 스트리밍 모드 (`--mode=fast`)
- 패킷 수집, 실시간 침입 탐지 시스템(IDS) 피드, 임베디드 패킷 탭 장비에 최적화.
- deep 모드의 지터, 도착 간격, 엔트로피 분석을 생략하고 TLS ClientHello 핑거프린트를 즉시 추출.
- Apple M4 코어 1개 기준 초당 약 20만 ClientHello 패킷 처리 (`BenchmarkFastStreamingLoop`, 부하가 큰 머신에서 패킷당 4~9µs, 유휴 상태의 0.2.0 측정값은 1.7µs). 5-튜플마다 플로우/세션 레코드를 유지하므로 메모리 사용량은 캡처 내 플로우 수에 비례.

### 2. 정밀 포렌식 & 위협 분석 모드 (`--mode=deep`)
- 침해사고 대응(IR), 악성코드 트래픽 분석(MTA), 보안관제센터(SOC) 텔레메트리에 최적화.
- 5-튜플 TCP 세션을 재조합하고, 패킷 도착 지터를 계산하며, SNI 호스트명의 섀넌 엔트로피를 측정하여 생성 알고리즘(DGA) 도메인을 탐지.
- SNI 없는 직접 IP 접속, 비정상 소수 암호 스위트 열거 등의 위협 행위를 점수화하여 플래그.

## 범위와 종료 코드

- TCP 위의 TLS만 분석합니다. QUIC과 DTLS는 지원하지 않습니다.
- 지원하지 않는 링크 계층의 프레임은 건너뛰고 그 수를 경고로 알립니다.
- 종료 코드 0: 캡처 전체를 읽음. 1: 파일을 열 수 없거나, 캡처가 잘렸거나 손상되었거나, 출력에 실패함(그때까지 읽은 내용은 보고되며 `-report-json`의 `capture_error`에도 기록). 2: 잘못된 명령줄.
- 내장 시그니처는 FoxIO가 공개한 값이거나 해당 클라이언트에서 직접 기록한 값입니다. 서로 다른 프로그램이 같은 TLS 스택을 쓸 수 있으므로 단서로만 사용하세요.

## 설치 및 빌드

```bash
git clone https://github.com/omakasekim/Sard.git
cd Sard
go build -o bin/sard ./cmd/sard
```

## CLI 사용법

```bash
# 기본 고속 스트리밍 모드로 PCAP 분석
./bin/sard -r capture.pcap

# 구조화된 NDJSON 출력과 정밀 상태 기반 포렌식 분석
./bin/sard -r capture.pcap --mode=deep --json

# 특정 SNI 도메인 필터링
./bin/sard -r capture.pcap -filter-sni="internal.vault"

# 위협 점수가 감지된 이상 플로우만 경보 출력
./bin/sard -r capture.pcap --mode=deep --alert
```

## 공급망 보안 검증

```bash
python3 .github/scripts/repo_guard.py . --strict
go test -v -race ./...
go test -run '^$' -fuzz FuzzClientHelloArenaDifferential -fuzztime 60s ./pkg/ja4
```

## 0.3.0 변경 사항: 양자 내성 키 교환 탐지

고전적 키 교환(x25519, secp256r1, 유한체 Diffie-Hellman)만으로 보호된 트래픽은 지금 녹화해 두었다가 대규모 양자
컴퓨터가 등장한 뒤 복호화할 수 있습니다. Sard는 각 TLS 세션이 어떤 키 교환을 사용했는지 보고합니다.

- ServerHello 이벤트: `key_exchange`(서버가 선택한 그룹의 IANA 이름, 예: `X25519MLKEM768`), `key_exchange_kind`
  (`hybrid`, `post-quantum`, `pre-standard-pq`, `classical`, `unknown`), `post_quantum`. ML-KEM 그룹은 TLS 1.3에만
  정의되어 있으므로 TLS 1.2 세션은 항상 고전적 키 교환으로 표시됩니다.
- ClientHello 이벤트: `key_shares_offered`, `post_quantum_offered`. 클라이언트가 양자 내성 그룹을 제안했는데 서버나
  중간 장비가 거절한 경우를 구분할 수 있습니다.
- 보고서: `post_quantum_sessions`, `classical_sessions`, `post_quantum_declined`.
- 표 출력: ServerHello마다 `[PQ X25519MLKEM768]`, `[CLASSICAL x25519]`, `[CLASSICAL x25519, PQ offered]` 표시.
- `-filter-pq yes|no|declined`: 해당하는 ServerHello 이벤트와 세션만 남깁니다.

테스트는 OpenSSL 3.5로 cloudflare.com과 실제로 주고받은 핸드셰이크(`pkg/ja4/testdata`)를 사용합니다.

```bash
sard -r capture.pcapng -filter-pq no
sard -r capture.pcapng -filter-pq declined -report-json
```

## 0.5.0 변경 사항

- JA4가 FoxIO 명세(`technical_details/JA4.md`)를 따릅니다. SNI 확장이 있으면 IP 주소를 담고 있어도 `d`, 없을 때만 `i`입니다. 0.5.0 이전에는 IP SNI에 `i`를 썼으므로 해당 지문이 달라집니다.
- 버전 필드는 `supported_versions`의 가장 높은 값입니다. 알 수 없는 값(예: TLS 1.3 드래프트)이면 `00`입니다.
- `pkg/ja4/spec_test.go`가 명세의 예제(JA4, JA4_o, JA4_r, JA4_ro)를 그대로 검증합니다.

## 0.2.0 변경 사항

- ServerHello 기반 JA4S, X.509 인증서 기반 JA4X 지문
- 다중 인터페이스 PCAP-NG 지원, 표준 입력(`-r -`) 지원
- 세그먼트로 분할된 ClientHello와 병합된 레코드를 처리하는 제한된 TCP 재조립
- 범주별 JA4/JA4S/JA4X 시그니처 데이터베이스, `-sigs`로 사용자 JSON 추가
- 비콘 탐지, `-filter-ja4s`, `-filter-category`, `-alert`, `-report-json`

## 라이선스

MIT License. Copyright (c) 2026 Jeong Hoon Kim (Aether Systems & Research Lab).
