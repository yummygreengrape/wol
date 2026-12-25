# wol

[![test](https://github.com/yummygreengrape/wol/actions/workflows/test.yml/badge.svg)](https://github.com/yummygreengrape/wol/actions/workflows/test.yml)

A Wake-on-LAN command for machines spread over more than one network. `wol <name>` wakes a powered-off device from
wherever you are, and the machines that run it share one list of devices, networks and nodes. A Windows, macOS or
Linux node that is also a device can be shut down or restarted from the other nodes once that has been turned on
there (on Linux this has been run on Fedora 45; on macOS not on a real machine yet).

- On the device's LAN, `wol <name>` broadcasts the magic packet directly.
- Elsewhere, it asks a node on that LAN to broadcast it, over SSH with a key restricted to wol requests only.
- For a router you have set up port forwarding on and marked for it, it also sends the packet to the router's public
  address from outside, so the device can be woken when no node on that LAN is on.
- The list of devices, networks and nodes is shared between nodes. Each entry carries its own change time, so edits made on
  different nodes merge without a central server.

Requires Python 3.9+ (standard library only), and OpenSSH on every node. Supports macOS, Windows, and Linux.

## Quick start

On a machine on the same LAN as the device, no SSH and no other machine needed:

```bash
curl -fsSLO https://raw.githubusercontent.com/yummygreengrape/wol/main/wol.py
python3 wol.py setup name laptop     # a name for this machine
python3 wol.py add router            # offers what it reads from the network you are on now
python3 wol.py add device            # the device's MAC, its router, and how to see that it is up
python3 wol.py <device>              # wake it and wait until it answers
```

On Windows use `curl.exe` (in PowerShell `curl` is another command) and `py wol.py`. To wake from other networks, or to share the list between machines, add nodes:
[Adding nodes](docs/nodes.md).

## Commands

```
wol <name>            wake a device and wait until it answers (-n: do not wait)
wol list              devices that can be woken (this node is marked)
wol status [<name>]   up / down / no check, without sending a magic packet
wol nodes             nodes and what this run's sync did with each
wol edit              edit networks, devices and nodes as a table
wol add router        add a network: asks for its name, gateway IP and MAC, broadcast address, port, forwarding
wol add device        add a device: asks for its name, MAC, router and what to check to see that it is up
wol remove router|node|device <name>
wol shutdown <name>   turn off a machine that is both a node and a device, a minute later
                      (within that minute: Enter does it at once, Ctrl-C cancels it)
wol reboot <name>     restart it and wait until it is back
wol cancel <name>     cancel the shutdown or restart scheduled there
wol help
```

## Documentation

- [Using wol](docs/usage.md): terms, how a device is woken and how the list is synced, waking through port
  forwarding, waking a dual-boot PC into a chosen OS, and what has not been run on real machines yet.
- [Adding nodes](docs/nodes.md): `wol add node`, setting a node up by hand, the PATH, and what a node's key can do.
- [Shutdown and restart](docs/power.md): `wol shutdown`, `wol reboot` and `wol cancel`, the minute in between, who may
  ask, and the sudo rule on macOS and Linux.
- [Security model and recommendations](docs/security.md): why nodes talk over SSH, what that leaves open, and how
  to set nodes up safely. Read it before adding nodes.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 tools/leak_check.py
```

GitHub Actions runs the tests on Linux, Windows and macOS (with the latest Python, Python 3.9 on Linux and the
Mac's own `/usr/bin/python3`) and the general leak rules on every push to `main` and on pull requests.

## 한국어 요약

wol 은 **여러 네트워크에 흩어진 장비를 어디서든 켜는 Wake-on-LAN 명령**이에요. 장비와 같은 LAN 에서는 매직 패킷을
직접 브로드캐스트하고, 다른 곳에서는 그 LAN 의 노드에게 SSH 로 대신 보내 달라고 부탁해요. macOS·Windows·Linux 에서
돌고, Python 3.9 이상(표준 라이브러리만)과 노드마다 OpenSSH 가 필요해요. 자세한 설명은 영어 문서에 있어요.

- **장비와 같은 LAN 에서는 노드 없이 한 대로 씁니다.** 위 "Quick start" 처럼 `wol.py` 를 받아 기기 이름을 정하고
  라우터와 장비를 등록하면 돼요. 밖에서 켜거나 목록을 여러 기기가 나눠 쓰려면 노드를 더해요(`docs/nodes.md`).
- **같은 네트워크인지는 게이트웨이의 MAC 으로 판정합니다.** 주소 대역만 같은 다른 장소(카페, 호텔)에서는
  브로드캐스트하지 않아요. 라우터를 바꾸면 기록한 MAC 도 고쳐 주세요.
- **목록은 중앙 서버 없이 노드끼리 맞춥니다.** 항목마다 변경 시각이 있어서 여러 노드에서 고친 내용이 합쳐지고,
  `setup`·`help`·`--version` 을 뺀 명령은 실행할 때마다 닿는 노드와 먼저 동기화해요.
- **밖에서 켜는 방식은 라우터마다 `relay`(기본값)와 `forward` 중에서 고릅니다.** `forward` 는 공유기의 공인 주소로도
  매직 패킷을 보내는데, 그 포트는 인터넷의 누구나 보낼 수 있고 장비 MAC 이 암호화 없이 지나가요(`docs/usage.md`).
- **듀얼 부팅 PC 는 `wol <이름>` 으로 원하는 OS 로 켭니다.** 다른 OS 가 먼저 떠 있으면 `wol reboot` 처럼 로그인한
  사람을 보여 주고 확인받은 뒤 재시작을 요청해요. 재시작은 1분 뒤이고 그 안에 Enter 면 바로, Ctrl-C 면 취소예요.
  각 OS 에서 `wol setup boot mode` 로 다음 부팅만 지정할지, 마지막에 켠 OS 를 계속 기본으로 둘지 고를 수 있어요.
- **종료·재시작은 그 노드에서 `wol setup power on` 으로 켠 경우에만 받습니다.** 어느 OS 든 암호를 보내지 않아서, 켜
  두면 wol 키를 가진 사람도 끌 수 있어요. 어느 OS 든 요청 1분 뒤에 꺼지고, 그 1분 안에는 Enter 로 바로 실행하거나
  Ctrl-C 로 취소해요. Mac·Linux 는 예약 순간부터 새 로그인을 막아서, 이 선택은 요청한 연결로 보내요. 다른 터미널의
  `wol cancel <이름>` 은 1분 안에 Windows 노드만 받아요. 취소하면 사람이 직접 건 종료 예약도 함께 취소돼요. Mac·Linux 에서는 이 명령이 `/etc/sudoers.d` 에 1분 뒤·바로 종료와 재시작, 취소 다섯 명령만 암호 없이 허용하는
  파일을 넣고, 끄면 지워요(`docs/power.md`).
- **모든 노드는 똑같이 믿는 대상입니다.** 노드 하나를 장악당하면 모든 노드의 목록 항목이 바뀔 수 있어요. 노드는 직접
  관리하는 기기만 두고, wol 때문에 SSH 포트를 인터넷에 열지 말고 VPN 으로 닿게 해 주세요(`docs/security.md`).
- **실제 장비에서 실행해 보지 않은 경로가 있습니다.** Windows 빠른 시작이나 최대 절전에서의
  `order` 유지, `wol add node` 한 번으로 새 노드를 처음부터 설정하는 과정, 실제
  Mac 노드의 종료·재시작·취소·"바로", 실제 공유기를 거친 포트포워딩이에요.

## License / 라이선스

MIT. See [LICENSE](LICENSE).

MIT 라이선스예요. [LICENSE](LICENSE)를 참고하세요.
