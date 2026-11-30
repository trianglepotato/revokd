# `internal/wgenforcer` 수동 검증 체크리스트

`internal/wgenforcer`는 wgctrl/nftables/conntrack을 실제로 호출하는 `linux.go`를 Linux 전용 빌드 태그로 분리해뒀습니다. 이 로직은 `GOOS=linux go build ./...`로 타입 레벨 검증만 마쳤고, 실제 netlink/wgctrl/nftables 호출은 이 저장소에서 실행한 적이 없습니다 (개발 머신이 macOS). 이 문서는 Linux 환경에서 그 실제 동작을 확인하는 절차입니다.

## 전제 조건

- Linux 커널 (WireGuard 모듈 내장, 커널 5.6+ 권장), root 또는 `CAP_NET_ADMIN`
- `nft` (nftables), `conntrack` (conntrack-tools) 설치
- Go 1.24+
- 테스트용 네트워크 네임스페이스 또는 격리된 VM/컨테이너 권장 (실제 nftables 규칙을 건드리므로 운영 서버에서 바로 실행하지 않기)

## 1. 테스트용 WireGuard 인터페이스 준비

```sh
ip link add wg0 type wireguard
wg genkey | tee server.key | wg pubkey > server.pub
wg genkey | tee peer.key | wg pubkey > peer.pub
ip addr add 10.10.0.1/24 dev wg0
ip link set wg0 up
wg set wg0 private-key server.key listen-port 51820
wg set wg0 peer "$(cat peer.pub)" allowed-ips 10.10.0.2/32
```

`wg show wg0`으로 peer가 등록됐는지 확인합니다.

## 2. nftables 규칙 준비 (revokd가 만들지 않는 부분)

`wgenforcer.LinuxConfig.NFTTable`/`NFTSet`은 **이미 존재하는** inet 테이블의 set 이름을 가리킵니다. revokd는 이 set에 원소(차단할 IP)를 추가/삭제만 하고, 테이블·체인·규칙 자체는 운영 쪽에서 미리 만들어둬야 합니다:

```sh
nft add table inet revokd
nft add set inet revokd blocked_tunnels { type ipv4_addr\; }
nft add chain inet revokd forward { type filter hook forward priority 0\; }
nft add rule inet revokd forward ip saddr @blocked_tunnels drop
nft add rule inet revokd forward ip daddr @blocked_tunnels drop
```

`nft list ruleset`으로 `revokd` 테이블과 빈 `blocked_tunnels` set이 보이는지 확인합니다.

## 3. revokd를 wg 모드로 기동

`wgenforcer.NewLinux`로 만든 `*Enforcer`는 `gateway.Enforcer`와 메서드 모양이 동일하므로 `gateway.Config.Enforcer`에 바로 꽂을 수 있습니다 (두 패키지는 서로 import하지 않고 구조적으로만 맞습니다):

```go
enf, err := wgenforcer.NewLinux(wgenforcer.LinuxConfig{
	Iface: "wg0", NFTTable: "revokd", NFTSet: "blocked_tunnels",
})
if err != nil {
	log.Fatal(err)
}
enf.RegisterPeer("test-session", wgenforcer.PeerKey(peerPubKeyBytes), net.ParseIP("10.10.0.2"))

gw := gateway.New(gateway.Config{
	ID: "gw-wg-1", ControlAddrs: []string{controlPlaneAddr},
	Key: ctlKey, Enforcer: enf,
})
gw.Start(ctx)
```

`RegisterPeer`에 넘기는 (sessionID, peer 공개키, 터널 IP) 매핑은 revokd가 만드는 게 아니라, 실제로 WireGuard peer를 발급하는 쪽(IdP/에이전트)이 세션을 열 때 알려줘야 하는 값입니다. 이 저장소에는 그 발급 경로가 없으므로 위처럼 직접 호출해 테스트합니다.

## 4. peer가 살아있는 상태에서 트래픽 흘려보기

peer 쪼에서 `10.10.0.1`로 핑/iperf 등을 보내 `wg show wg0`의 `transfer` 수치가 올라가는지 확인합니다. 이 수치가 `Enforcer.Usage()`가 읽는 값입니다 (`gateway.reportLoop`가 주기적으로 읽어 control plane에 보냄).

## 5. 철회 트리거 및 확인

control plane에서 `test-session`을 철회시킵니다 (수동 `Plane.Revoke` 호출이나 대량 전송 자동 탐지 둘 다 같은 `Enforcer.Enforce` 경로를 탑니다). 철회 직후 아래를 확인합니다.

| 확인 대상 | 명령 | 기대 결과 |
|---|---|---|
| peer 제거 | `wg show wg0` | 해당 peer가 목록에서 사라짐 |
| nftables 차단 | `nft list set inet revokd blocked_tunnels` | `10.10.0.2`가 원소로 추가됨 |
| conntrack 정리 | `conntrack -L \| grep 10.10.0.2` | 기존 연결 항목이 남아있지 않음 |
| 기존 트래픽 | peer 쪼의 진행 중이던 전송 | 즉시 끊김 (재시도해도 drop) |
| 재접속 | peer가 같은 설정으로 다시 handshake 시도 | peer가 제거됐으므로 handshake 자체가 실패 |

## 알려진 한계 (이 구현 자체의)

- **IPv4만 지원합니다.** `linuxNFT.BlockIP`/`linuxConntrack.FlushIP` 둘 다 `ip.To4()`가 nil이면 에러를 반환합니다. IPv6 터널을 쓴다면 별도 작업이 필요합니다.
- **nftables 규칙은 revokd가 만들지 않습니다.** set만 조작하므로, 2단계의 테이블/체인/규칙이 없으면 set에 IP를 넣어도 아무것도 차단되지 않습니다.
- **세션↔peer 매핑을 revokd가 발급하지 않습니다.** `RegisterPeer`를 호출하는 쪽(실제 운영에서는 IdP/프로비저닝 에이전트)이 정확한 바인딩을 넘겨야 하고, 이 저장소에는 그 발급 경로가 없습니다.
- **conntrack 삭제는 origin 방향의 src/dst만 봅니다.** NAT가 끼어 있는 경로에서는 reply 방향 튜플도 지워야 할 수 있는데, 이 구현은 origin만 다룹니다.
- 이 문서의 절차 자체가 아직 실제로 실행되어 검증된 적이 없습니다 — 코드가 실제 라이브러리 API와 타입은 맞지만(크로스 컴파일로 확인), 런타임 동작은 다음에 Linux 환경에서 처음 실행하는 사람이 확인해야 합니다.
