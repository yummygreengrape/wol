# Adding nodes

Back to the [README](../README.md). What nodes are is in [Using wol](usage.md#terms); when you need one is in
[Recommendations](security.md#recommendations).

## Add a node

```
wol add node
```

The full `wol add node` command has been run on an already configured node. Its setup steps have also been used
to register a new Fedora node, including real restricted key registration on Fedora and macOS. Windows
`authorized_keys` handling has been checked by adding and removing a test line.

Run it on a machine whose normal ssh already reaches the new one without typing anything (that login, and turning
sshd on there, are yours to set up). It asks for the name, the ssh destination (an ssh alias of this machine is
turned into `user@host`, which is what the other nodes use), the OS and the router, and then:

- (a) installs wol there and puts it on the PATH. A wol there that says it is another version is replaced only
  after asking; a machine that does not answer the question at all (no wol, or one from before 0.2) gets this
  version without asking; an answer that cannot be read stops the run and nothing is installed. (b) gives the node
  its name,
- (c) creates the node's own wol key, after asking. The key has no passphrase; what limits it is the line it is
  registered with,
- (d) registers the keys both ways. Every `restrict,command=...` line is shown first and added only after `y`; the
  node whose file it is makes the line and changes its own `authorized_keys` (a backup goes to
  `~/.config/wol/backup/`; owner, group and mode stay, on Windows owner, group and ACL; on macOS and Linux ACL
  entries, extended attributes and hard links of that file are not carried over to the new file). On Windows, if the
  file's ACL is not marked as automatically inherited (seen in the temporary folder of GitHub's Windows runners),
  the replacement comes out with a copy of each inherited entry as an entry of its own; wol counts that as a changed
  ACL, puts the old file back and says so, and the line is left to add by hand. That connection stays open
  while wol waits until the node says the file was replaced and then opens a new login, which has to succeed: sshd
  reads the file when a login starts, so only a login begun after the change shows that the changed file still lets
  you in. If none does within 30 seconds, the node undoes the change by itself. wol goes by what the node says about
  its own file: "not changed" is a to-do and the run goes on; put back, not put back, or no clear answer stops it
  (in the last two cases it says that the file has to be looked at),
- (f) adds the node to the list and sends the list, (e) records the host keys in both directions and shows the
  fingerprints to compare (only towards nodes that accept requests). Where the wol key is not let in yet (you
  declined a line, the node refused to change its file, this node has no wol key) that is a to-do; any other failure
  of this node's first contact, such as a host key that is not the one already recorded, stops the run before
  another node is told to contact that address,
- (g) asks whether the node is also a device that can be woken.

Steps that are already done are skipped, so the same command can be run again: after a failure, or later for a node
that could not be reached (it says what is left to do by hand). It does not touch an `authorized_keys` that is a
symbolic link, on Windows one that does not exist yet or belongs to another owner, or a line it was not asked to add;
such a node becomes a to-do with the reason. If the key also has another line in that file (with or without
options), it says so when the wol line is added and when it was already there (not where you declined the line or
the node refused to change its file): sshd goes by the first line that accepts a key.
`wol remove node <name>` takes the entry out of the list and, if you say so, the node's key line out of the other
nodes' `authorized_keys`: only `restrict,command=... serve` lines with that node's key (a line that gives the
same key a plain login is not wol's and stays; nothing points it out here), each shown first, with the same login
check on the other nodes (not for this node's own file: you are in front of it). If a change had to be
put back or it is not known what happened to a file, the entry stays in the list and the command can be run again.
If the key cannot be read from the node any more, a node's single line with the comment `wol@<name>` is offered
instead; with none or several, nothing is removed there and it says what to look at. Nothing is changed on the
removed node itself: the other nodes' lines in its `authorized_keys`, its own wol key and its `wol setup power`
switch stay until you clear them away there.

## Set up a node by hand

```
wol setup install <ssh destination> --os macos|windows|linux    copy the program there over your normal ssh,
                                                                put wol on the PATH there
wol setup keygen                                                on each node: its own wol key
wol setup authorize <public key>                                on the receiving node: prints the authorized_keys line
wol setup trust <node>                                          first contact: records and shows the host key
wol setup power [on|off]                                        on a node: whether it takes shutdown and reboot
                                                                requests from the other nodes (off until turned on)
wol setup boot [on|off]                                         on a node: whether it can restart into another OS
                                                                of the same machine (off until turned on)
wol setup path                                                  put ~/.local/bin on the PATH of every shell
```

`setup install` first looks at the destination: if a `wol` is already there that is not this program, nothing is
copied and it says what can be done (`--name wol-next` to install next to it, `--replace` to keep the old file as
`wol.bash-bak`, on Windows `wol.cmd.bash-bak`). The last step runs `wol --version` there the way a one-line ssh
command would; it fails if that does not answer as the version just installed.

The wol key has no passphrase (nodes sync without a person present); what protects it is the authorized_keys line,
which limits the key to `wol serve` (`restrict,command=...`). It contains the absolute path of that
node's Python: after moving or upgrading Python, run `wol setup authorize` again and replace the line. Give the node
a name in `~/.config/wol/node` and add it under `[node]` with `wol edit`.

To run `wol` over ssh as a one-line command (`ssh <node> wol <name>`), `~/.local/bin` must be on the PATH of
non-login shells too. `wol setup install` takes care of it (it runs `wol setup path` on the node): on macOS a line in
`~/.zshenv` (`~/.zprofile` is read by login shells only), on Linux in `~/.profile` and `~/.bashrc`, on Windows the
absolute path appended to the user PATH, with the registry value's type kept and the old value saved in
`~/.config/wol/user-path-backup-<time>.txt`. Nothing is changed where it is already there: on macOS a non-login
zsh is asked for its PATH, so any way of setting it counts. On Windows a terminal that is already open keeps the
old PATH until it is closed. On Linux, put the PATH line before any early return for non-interactive shells in
`~/.bashrc`. The installer and one-line SSH check have been tested on Fedora.

## What a node's wol key can do

What a holder of a node's wol key can ask another node for, and nothing else: wake a device on that node's network,
read the list, send a list to be merged, be told who is logged in there (names and kinds of session, and whether
the node takes the next request), shut that node down or restart it if `wol setup power on` was run there, request a
restart into another OS if `wol setup boot on` was run there (with the mode shown by `wol setup boot mode`),
and, while one of these is scheduled there,
have it done at once or cancel it (a cancel stops any shutdown scheduled there).

Shutdown and restart, and who may ask for them, are in [Shutdown and restart](power.md).

## 한국어 요약

노드를 더하고 손으로 설정하는 방법, 노드 키로 할 수 있는 일을 적은 문서예요.

- **`wol add node` 한 번으로 새 노드를 설정합니다.** 평소 쓰는 ssh 로 암호 없이 닿는 기기에서 실행하면 wol 설치, 전용
  키 생성, 양방향 키 등록, 호스트 키 기록, 목록 추가를 차례로 해요. 이미 끝난 단계는 건너뛰어서 실패한 뒤 다시 실행해도 돼요.
- **`authorized_keys` 는 줄을 보여 주고 `y` 를 받은 뒤에만 고칩니다.** 고친 뒤 새 로그인이 되는지 확인하고, 30초 안에
  안 되면 그 노드가 스스로 되돌려요. `wol remove node` 도 같은 확인을 거쳐 다른 노드에서 그 키 줄을 지워요.
- **손으로 설정할 때는 `wol setup install`·`keygen`·`authorize`·`trust` 를 씁니다.** 종료·재시작과 다른 OS 로 재시작은
  각 노드에서 `wol setup power on`·`wol setup boot on` 으로 켜야 받아요(둘 다 기본은 꺼짐).
- **노드 키로는 정해진 요청만 할 수 있습니다.** 장비 켜기, 목록 읽기·보내기, 로그인한 사람 묻기, 켜 둔 노드의 종료·재시작과
  다른 OS 로 재시작, 예약된 것을 바로 실행하거나 취소하기예요.
