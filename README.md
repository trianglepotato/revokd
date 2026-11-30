# revokd

세션 단위 접근 철회를 VPN 게이트웨이 데이터 경로까지 실시간으로 전파하는 Go 구현. 유출이 의심되는 세션의 새 연결과 이미 열린 연결을 함께 끊고, Active-Active 게이트웨이 전체의 적용을 ACK로 확인합니다.

데모/테스트가 쓰는 기본 경로(TCP 중계 게이트웨이, control plane)는 Go 표준 라이브러리만 사용합니다. 실제 WireGuard 연동(`internal/wgenforcer`, Linux 전용)은 `wgctrl`, `google/nftables`, `go-conntrack`을 씁니다 — 이 세 라이브러리 전부 Linux 커널 기능을 다루므로 빌드 태그로 분리돼 있고, macOS 등 다른 OS에서는 컴파일 대상에서 제외됩니다.

## 개발 일지

| 날짜 | 작업 |
|---|---|
| 2026-11-12 | 문제 정의와 설계 초안 작성 (`docs/design.md`): 토큰 만료만으로는 열린 터널이 끊기지 않는 문제, 세션 단위 철회 이벤트, Active-Active ACK, 실패 시나리오 정리 |
| 2026-11-14 | 설계 보완: 대안 비교(토큰 만료, peer 제거, 세션 철회), 검증 지표 정의 |
| 2026-11-15 | Go 프로토타입 구현 (제어 채널, 정책 저장소, 게이트웨이, 탐지기), 통합 테스트, 30회 반복 측정 |
| 2026-12-01 | Control plane Primary-Standby 이중화 (WAL, replica 미러링, `Promote()`), 게이트웨이 다중 control 주소 failover, 신규/재접속 게이트웨이 전체 상태 동기화(`TypeSync`), failover 측정 |
| 2026-12-01 | `gateway.Enforcer` 인터페이스 추출(TCP 중계를 `relayEnforcer`로 이동, 동작 변화 없음), 실제 WireGuard 집행(`internal/wgenforcer`: wgctrl peer 제거 + nftables 차단 + conntrack 삭제) 추가. 결정 로직은 fake로 유닛테스트, 실제 netlink 호출은 Linux 크로스 빌드로 타입만 검증 (`docs/linux-verification.md`에 실행 체크리스트) |

## 배경

AI를 활용해 취약점에 접근하는 공격으로 대규모 개인정보 유출 사례가 늘어나면서, 이상 징후를 관찰하는 즉시 접근을 끊을 수 있는 구조가 필요하다고 판단해 만들었습니다. 인증 토큰을 만료시키거나 철회해도 이미 열린 터널과 연결은 바로 끊기지 않습니다. 이 프로토타입은 탐지 결과를 별도의 인증된 제어 채널로 게이트웨이에 보내, 새 연결과 이미 열린 연결을 함께 차단합니다.

## 측정 결과

단일 호스트, loopback TCP, 게이트웨이 2대(Active-Active), 30회 반복. 유출 세션은 20 MB/s로 내려받고, 같은 시간에 정상 세션이 512 KB/s로 내려받습니다. 탐지 기준은 2초 안에 5 MB입니다.

| 지표 | 보고 주기 50ms | 보고 주기 10ms |
|---|---|---|
| 탐지 → 두 게이트웨이 ACK (p50 / p95) | 0.22 / 0.43 ms | 0.18 / 0.28 ms |
| 기준 초과 → 연결 차단 (p50 / p95) | 27.8 / 46.6 ms | 6.2 / 10.7 ms |
| 기준 초과 후 추가로 넘어간 데이터 (p50 / p95) | 0.55 / 0.94 MB | 0.12 / 0.20 MB |
| 차단 후 다른 게이트웨이로 재접속 | 30/30 거부 | 30/30 거부 |
| 정상 세션 오탐 | 0건 | 0건 |

차단 지연의 대부분은 게이트웨이가 사용량을 보고하는 주기입니다. 제어 채널로 철회를 전파하고 ACK를 받는 데는 1ms 미만이 걸립니다. 보고 주기를 줄이면 추가 유출량이 줄지만 제어 채널 트래픽이 늘어나는 트레이드오프가 있습니다. 원본 데이터는 `bench/` 폴더에 있습니다. `go run ./cmd/demo`를 실행하면 감사 로그(`audit.log`)가 함께 생성됩니다.

loopback 측정이라 실제 네트워크 지연은 포함되지 않았습니다. 실제 환경에서는 게이트웨이와 제어 서비스 사이 RTT만큼 늘어납니다.

### Control plane failover

단일 호스트, loopback TCP, 게이트웨이 1대, control plane 2대(primary + standby, WAL 복제). 매 회 primary에서 세션을 하나 철회해 standby가 미러링했는지 확인한 뒤 primary를 종료하고 standby를 승격, 게이트웨이가 재접속해 그 세션을 계속 거부하는지 검사합니다. 30회 반복.

| 지표 | lease TTL 300ms | lease TTL 1s |
|---|---|---|
| primary 종료 → 게이트웨이 재접속 (p50 / p95) | 12.5 / 20.0 ms | 13.4 / 17.4 ms |
| failover 후 기존 철회 상태 유지 | 28/30 | 30/30 |

lease TTL 300ms에서 2건 실패한 원인은 보안 구멍이 아니라 측정 그 자체의 타이밍입니다: 재접속 성공 확인과 바로 다음의 재확인 사이에 하트비트(50ms 주기)가 한 번 더 오기 전에 lease가 만료된 경우로, `control-lease-expired`로 거부됐습니다(즉 세션이 열린 게 아니라 아예 거부됨, fail-closed가 의도대로 작동). lease TTL을 1초로 늘리면 30/30 유지됩니다 — 보고 주기 트레이드오프와 같은 종류의 선택입니다. `go run ./cmd/demo -ha -trials 30`으로 재현합니다.

## 구조

```
client --(data)--> gw-a --+--> upstream (보호 리소스)
client --(data)--> gw-b --+
gw-a, gw-b <--(제어 채널, HMAC 서명)--> control plane primary <--(WAL 복제)--> control plane standby
```

게이트웨이는 control 주소 목록(`[primary, standby]`)을 순서대로 시도합니다. primary가 죽으면 standby로 failover하고, standby는 `Promote()` 호출 전까지는 primary의 결정을 미러링만 할 뿐 스스로 탐지·철회하지 않습니다.

| 패키지 | 역할 |
|---|---|
| `kit/envelope` | 범용 인증 프레이밍. 메시지 타입+페이로드를 HMAC-SHA256으로 서명해, 다른 메시지 종류로 재사용(replay)하지 못하게 함. 이 도메인(VPN/세션)을 전혀 모르는 공용 모듈 |
| `kit/idgen` | 범용 랜덤 ID 생성기 |
| `internal/control` | 제어 채널에서 주고받는 메시지 정의(Event/Hello/Ack/Usage/Heartbeat/Sync)와 세션 토큰 파생. `kit/envelope` 위에 도메인 스키마만 얹음 |
| `internal/policy` | 게이트웨이의 세션 정책 상태. 이벤트 ID로 중복을 무시하고, 세션별 단조 증가 epoch로 늦게 도착한 옛 이벤트가 새 결정을 덮지 못하게 함. 신규/재접속 게이트웨이를 위한 전체 스냅샷 적용(`ApplySnapshot`)도 같은 epoch 규칙을 씀 |
| `internal/gateway` | 세션 정책과 제어 채널을 관리하는 오케스트레이션. `Enforcer` 인터페이스(데이터 경로를 실제로 끊는 부분)를 통해 동작하고, 철회를 받으면 `Enforcer.Enforce`를 호출한 뒤 ACK. control 주소를 순서대로 시도해 끊기면 다음 주소로 failover. 제어 채널 lease가 끊기면 새 연결을 거부(fail-closed) |
| `internal/gateway`(`enforcer.go`) | 기본 `Enforcer`: TCP 중계. 세션별 연결(flow)과 전송량을 추적하고 HELLO/토큰 핸드셰이크로 admission을 결정. 데모/테스트가 쓰는 경로 |
| `internal/wgenforcer` | 실제 WireGuard용 `Enforcer`(Linux 전용). 세션↔peer 바인딩을 들고 있다가 철회 시 wgctrl로 peer 제거, nftables set에 터널 IP 추가, conntrack 항목 삭제. `gateway.Enforcer`를 import 없이 구조적으로 만족 |
| `internal/controlplane` | 모든 게이트웨이의 사용량을 합산해 슬라이딩 윈도우로 탐지하고, 철회 이벤트를 전 게이트웨이에 보내 ACK를 모음. 결정을 WAL에 먼저 기록하고 standby에 복제. 감사 로그 기록 |
| `cmd/demo` | 전체 시스템을 띄워 반복 측정 (`-ha`로 failover 시나리오) |

## 설계 판단

- **세션 단위 철회 + 게이트웨이 집행**: 토큰 만료만으로는 열린 연결이 남고, WireGuard peer 제거는 사용자 전체 접속을 끊습니다. 세션 단위로 철회하고 게이트웨이가 해당 세션의 연결만 닫습니다.
- **게이트웨이 사용량 합산**: Active-Active에서 트래픽을 여러 게이트웨이로 나눠 탐지를 피하지 못하도록 세션별 사용량을 게이트웨이 전체에서 합산합니다.
- **집행 후 ACK**: 게이트웨이는 연결을 실제로 닫은 다음 ACK를 보냅니다. ACK가 오지 않은 게이트웨이는 `Pending()`으로 확인할 수 있습니다.
- **제어 채널 단절 시 fail-closed**: 철회를 받을 수 없는 게이트웨이는 새 연결을 받지 않습니다. 가용성보다 유출 방지를 우선하는 선택이며, 실제 운영에서는 리소스 민감도별로 다르게 둘 수 있습니다.
- **Control plane은 Primary-Standby + WAL 복제, 자동 리더 선출은 아님**: etcd/Raft 같은 외부 코디네이터 없이 stdlib만으로 이중화하기로 했습니다. standby는 primary의 모든 결정(Sync/Event)을 미러링하지만 `Promote()`를 호출하기 전까지는 스스로 탐지·철회하지 않습니다 — 즉 failover 시점 판단(수동 또는 타임아웃 워처)은 운영 쪽 책임이고, 두 노드가 동시에 자신을 primary로 여기는 split-brain을 막는 펜싱 메커니즘은 없습니다. 네트워크 분할로 옛 primary가 살아있는 상태에서 standby를 승격하면 두 플레인이 독립적으로 결정을 내릴 수 있다는 뜻이고, 이는 범위 밖의 한계로 남겨둡니다.
- **신규/재접속 게이트웨이는 전체 스냅샷(`TypeSync`)으로 동기화**: 새로 합류하거나 failover로 다른 control plane에 붙은 게이트웨이가 과거 개별 이벤트를 놓쳐도, 현재 전체 상태를 한 번에 받아 바로 일치시킵니다. 이미 열려 있던 flow도 이 스냅샷으로 뒤늦게 닫힐 수 있습니다.

## 테스트

```
go test -race ./...
go run ./cmd/demo -trials 30
go run ./cmd/demo -ha -trials 30
GOOS=linux GOARCH=amd64 go build ./...   # wgenforcer/linux.go 타입체크 (실행 검증 아님)
```

| 테스트 | 검증 내용 |
|---|---|
| 수동 철회 시 두 게이트웨이의 기존 연결 차단 | 같은 세션이 gw-a, gw-b에 연결을 가진 상태에서 둘 다 끊기고 두 ACK 모두 `applied` |
| 철회 후 재접속 거부 | 두 게이트웨이 모두 `revoked`로 거부 |
| 대량 전송 자동 철회 | 기준 초과 시 자동 철회 및 연결 차단 |
| 정상 트래픽 미차단 | 기준 이하 세션은 끊기지 않음 |
| 중복 이벤트 | 같은 이벤트 재전송 시 `duplicate`로 ACK, 상태 변화 없음 |
| 순서 역전 | 늦게 온 옛 restore가 새 revoke를 되돌리지 못함 |
| 위조 메시지 | 페이로드 변조, 메시지 종류 변조, 다른 키 모두 거부 |
| 제어 채널 단절 | lease 만료 후 새 연결 `control-lease-expired`로 거부 |
| WAL 재생 | WAL 파일을 재생해 재시작한 plane이 epoch/revoked 상태를 복구 |
| Standby 미러링 | primary의 revoke를 standby가 그대로 반영하고, `Promote()` 전에는 Usage/수동 revoke를 무시 |
| Control plane failover | primary 종료 → standby 승격 → 게이트웨이가 다음 control 주소로 재접속해 기존 철회 유지 + 새 대량 전송도 자동 철회 |
| wgenforcer 결정 로직 (fake 백엔드) | 세션↔peer 바인딩, peer 제거/nft 차단/conntrack 삭제를 모두 시도하는지, 바인딩 없는 세션은 무시하는지, 실패해도 나머지 단계는 계속하는지 |

## 한계

- **데모/테스트 경로는 실제 VPN이 아닙니다.** WireGuard 터널 대신 TCP 중계 게이트웨이(`relayEnforcer`)에서 집행합니다. 실제 WireGuard 연동(`internal/wgenforcer`: peer 제거 wgctrl, 터널 IP 차단 nftables, conntrack 항목 삭제)은 구현과 결정 로직 유닛테스트, Linux 크로스 빌드 타입체크까지는 마쳤지만, **실제 netlink/WireGuard 인터페이스로 실행해 확인한 적은 없습니다** (개발 머신이 macOS). `docs/linux-verification.md`에 다음에 Linux 환경에서 돌릴 사람을 위한 체크리스트를 남겼습니다.
- **세션↔WireGuard peer 매핑을 revokd가 발급하지 않습니다.** `wgenforcer.RegisterPeer`를 호출하는 쪽(실제로는 IdP나 프로비저닝 에이전트)이 세션과 peer 공개키·터널 IP를 연결해줘야 하고, 이 저장소에는 그 발급 경로가 없습니다.
- **nftables 규칙 자체는 revokd가 만들지 않습니다.** 미리 존재하는 set에 IP를 추가/삭제만 합니다. 테이블·체인·차단 규칙은 운영 쪽에서 준비해야 합니다.
- **Control plane 이중화는 자동 리더 선출이 아닙니다.** Primary-Standby + WAL 복제이고, failover 시점 판단과 split-brain 방지는 운영 책임으로 남아 있습니다 (설계 판단 섹션 참고).
- 탐지는 전송량 기준 하나만 씁니다. 실제로는 목적지, 리소스 민감도, 기기 상태 등을 함께 봐야 합니다.
- 이미 전달된 데이터는 회수할 수 없습니다. 차단은 탐지 이후의 추가 전송을 막습니다.
- 세션 토큰은 HMAC으로 단순화했습니다. 실제로는 IdP가 발급한 짧은 수명의 토큰을 씁니다.

## 기존 기술과의 관계

같은 문제를 다루는 표준과 제품이 이미 있습니다. OpenID의 CAEP(Continuous Access Evaluation Profile)는 IdP가 `session-revoked` 같은 이벤트를 서비스에 푸시하는 표준이고, Microsoft Entra의 CAE, Okta, Google Workspace가 이를 지원합니다. Cloudflare Zero Trust도 사용자 세션과 WARP 기기 등록을 철회하는 API를 제공합니다.

이 프로토타입은 그 아이디어를 새로 만든 것이 아니라, 같은 원칙을 VPN 게이트웨이의 데이터 경로까지 내려서 "이미 열린 연결을 실제로 끊고, 모든 게이트웨이의 적용을 확인한다"는 부분을 직접 구현하고 측정한 것입니다. 이벤트 형식(subject, 이벤트 ID, 발행 시각)도 CAEP의 session-revoked를 참고했습니다.
