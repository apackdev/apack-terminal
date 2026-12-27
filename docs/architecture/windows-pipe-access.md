# Who may open the broker's pipe on Windows

On a Unix system the broker's socket is a file in the app's own data directory and the filesystem has
already answered this. A Windows named pipe has not: it carries a security descriptor, and **the default one
a pipe gets grants read access to Everyone**, the anonymous logon included. What crosses this pipe is every
byte the user's shells print and every key they type into them, so the default is wrong here in a way that
fails nothing and shows nothing.

So the listener is created with a descriptor of its own (`crates/apack-os/src/security.rs`, `security_windows.rs`), and a descriptor that cannot be
built refuses the listen rather than falling back — falling back would mean serving terminal output to every
local account because something about the token could not be read.

## What the code asks for

`windows_pipe_sddl(sid)` is the whole of the decision, as SDDL:

```
O:{sid}D:P(A;;GA;;;{sid})(A;;GA;;;SY)
```

The owner is the account that started the broker; the DACL is protected, so nothing is inherited into it;
that account and `SYSTEM` may do everything. **Everyone else is denied by absence**, which is what makes the
`P` load-bearing, and `crates/apack-os` unit tests verify `windows_pipe_sddl` on every platform — the broadest ACE in
Windows should not be one edit away on the one platform most developers here cannot run.

## What the object actually holds

Read off a live pipe on the Windows development VM, 2026-11-09, with
`GetNamedSecurityInfoW(SE_FILE_OBJECT, OWNER | GROUP | DACL)` and
`ConvertSecurityDescriptorToStringSecurityDescriptorW`, against a broker started from
`target\debug\apack-terminal.exe \\.\pipe\apack-acl-check`:

```
O:LAG:S-1-5-21-…-513D:P(A;;FA;;;LA)(A;;FA;;;SY)
```

The starting account is `S-1-5-21-…-500`. So, term by term:

| what | asked | held | |
|---|---|---|---|
| owner | `S-1-5-21-…-500` | `LA` | the same account; `LA` is SDDL's abbreviation for it |
| DACL | protected, two allow ACEs | protected, two allow ACEs | |
| the grants | `GA` | `FA` | the same access: `GA` is a *generic* right, which the object resolves against its own mapping, and a file object's name for all of it is `FA` |
| group | the user's SID | the token's primary group | **the descriptor's group does not reach the object** |

**This is the measurement that says the descriptor reaches the kernel at all**, which no string test can
show: `interprocess`'s `security_descriptor` is taken on trust until something reads the object back. It
does, and nothing but the starting account and `SYSTEM` is granted anything.

**The group was dropped because of this reading, and the same reading taken again proves the drop changed
nothing.** With `G:` gone from `windows_pipe_sddl`, a rebuilt broker's pipe reports the same owner, the same two
ACEs and the same `…-513` group — so the group on the object was never ours to set. Nothing referenced it
either: no ACE names it, and the pipe is inherited into by nothing. A descriptor should not say things the
object will not hold.

## A second account

**Refused in every direction.** On the development VM, 2026-11-15, a throwaway local account (not an
administrator) tried the pipe of a broker the first account had started, through .NET's
`NamedPipeClientStream`: for reading and writing, for reading alone and for writing alone, each was
`Access to the path is denied`. That is the DACL above doing what Windows' semantics say it does, now seen.

**What a second account does add is the name.** A pipe's name is one namespace for the whole machine, and any
account may create a pipe under a name nobody holds yet — with a descriptor that lets this user in. A client
connecting by name then reaches the other account's process, and the DACL on *our* pipe has nothing to say about
it. So a client or proxy asks whose the pipe it reached is before it carries a byte (`crates/apack-os/src/transport_windows.rs`,
`owned_by_this_user`), as it asks the kernel for the peer's uid on POSIX (`crates/apack-os/src/transport.rs`).
An owner is the creator or a SID the creator holds, so an ordinary account cannot make a pipe that answers with
ours. In the same run the second account created such a pipe, open to Everyone, and the first account's proxy was
pointed at it: the proxy refused and the other account's pipe received 0 bytes. Reading that owner is verified
in `crates/apack-os` on Windows against a pipe created with the broker's own security descriptor.

## A broker that runs elevated

**The descriptor names the user, not how much the user may do.** A broker started from an elevated prompt has the
same SID as the user's programs that are not elevated, and its pipe says nothing about integrity levels. Whether
Windows then lets such a program in, and with it into a shell that is elevated, has not been tried. A label that
kept it out (`S:(ML;;NW;;;HI)`) would also keep the user's own ordinary client from the one broker that holds the
name.

## No second check after accept

**The DACL is the whole of the server's answer.** The kernel checks it against the client's own token when
the client opens the pipe, so every connection the broker accepts was admitted by it: this user, or `SYSTEM`.
`crates/apack-os` reads that DACL back off a live listener on Windows CI (protected, two allow ACEs, this user and
`S-1-5-18`).

An earlier check after accept asked `GetNamedPipeClientProcessId` for the client's PID and compared that
process's token user with ours. It is gone: a PID names a process, not the credentials the connection was
opened with, and the process may have exited and its PID been reused between connect and `OpenProcess`. A
check by the connection's own token (`ImpersonateNamedPipeClient` + `OpenThreadToken`) reads the same token
the DACL was already checked against, so it could only ever refuse a client the DACL admitted on purpose
(`SYSTEM`), and Windows refuses it until the server has read from the pipe, which would move the check to
the first read on a thread that runs, for that moment, as the client.

**The client end admits identification only.** The proxy and the Rust client open the pipe with
`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: whoever serves the name may learn who connected but cannot
act as them. Without it a pipe is opened at `SecurityImpersonation`, and a squatter with
`SeImpersonatePrivilege` could impersonate the connecting user as soon as the pipe handle opens (verified on
Windows CI). Opening at `SECURITY_IDENTIFICATION` lets the kernel refuse impersonation unconditionally before
any ownership probe or byte exchange. Both the identification level and the server DACL are checked on Windows CI.

## A name someone else took first

**The name is predictable, so it can be taken before the broker starts.** `\\.\pipe\apack-terminal-<SID>`
is built from a SID any local account can read. Another account that creates a pipe of that name first holds
it for as long as it likes, and three things follow from that, each handled in `transport_windows.rs`:

- **The broker's bind fails, and the failure does not say whose the name is.** The listener's first instance
  is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, which fails with `ERROR_ACCESS_DENIED` when any pipe of that
  name exists — ours or not. So a failed bind asks: it connects to the name, bounded, and reads the owner of
  what answered. Only a pipe this user owns is `OsError::AlreadyHeld` (exit 3, "a broker is running"). A pipe
  owned by another account, or one that refuses this process (our own DACL always admits its user), is
  `OsError::HeldByAnotherUser`, and a holder that does not answer in time is an I/O error. Neither is
  reported as a broker already running.
- **A client never waits on the name forever.** `interprocess`'s connect waits for a busy pipe with
  `WaitNamedPipeW(NMPWAIT_WAIT_FOREVER)`. A pipe that keeps every instance busy would hang the proxy, so the
  client end is opened here, waiting at most `PIPE_CONNECT_TIMEOUT` (2 s). The broker keeps an instance
  listening at all times, so a wait only covers the moment between two accepts.
- **A refusal is named.** A connect the holder's DACL refuses reports that the name is held by another
  account's process, rather than a bare "Access is denied".

**What this does not do is give the name back.** The squatter still holds it; the user now sees why and can
pass `--socket` another name. Removing the class — a random pipe name per broker, published in a file only
the user can read under `%LOCALAPPDATA%` — changes how every client finds the broker (`serve`, `proxy`, the
Rust client, `--socket`, and the autostart race that `HELD_EXIT` settles), and needs its own design for a
stale or missing rendezvous file. It is left for a change of its own.
