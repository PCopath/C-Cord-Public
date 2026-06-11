# CLAUDE.md — C-Cord Phase 1 Brief

> **This file is the single source of truth for Phase 1 of the C-Cord
> project.** It is written for an AI coding assistant (Claude Code)
> that will produce all the source code and per-section text.
>
> **Scope of this file is Phase 1 (F1–F4) only.**

---

## 0. How to use this document

Claude Code: read sections **1–7** before writing any code. Sections
**8–11** are reference for edge cases, acceptance criteria, and
glossary.

Anyone else: §1 and §2 are the most important sections. §1 says
what is being built and who is responsible. §2 lists the four
deliverables.

---

## 1. Project at a glance

**C-Cord** is a simplified Discord-style chat server, written in C,
for the *Applied Cryptography* course (Master's in Cybersecurity,
IPG, 2025/26; Prof. Jorge Sá Silva). The full project has four
phases over eight weeks; this brief covers **Phase 1 only**, defense
on **16/05/2026**, worth **1 point**.

### Team and roles

The project specification on page 4 lists six roles. The group has
agreed to use three of them. Each role produces its own section,
and the Team Manager compiles the sections into the final report.

| Member               | Role                                    |
|----------------------|-----------------------------------------|
| **Faustino Cunha**       | Team Manager                            |
| **Mehmet Yasir Balcı**   | Account Manager                         |
| **Ali Anıl Hazar**       | Development team                        |
| **Edson Muandula**       | Development team                        |

### Role definitions (verbatim from the project document)

- **Team manager** — Coordinate the group and the tasks of its
  members. Prepare general and individual planning for the 3 stages
  of the project. Create the Gantt map. Make the presentation of
  the work in the evaluation class of task 1.
- **Account Manager** — Propose and justify functional and
  non-functional requirements, operating diagrams, and application
  mockups.
- **Development team (1–3 people)** — Develop the necessary
  software for each step.

### Anchored to the lecturer's starter code

Two files in the project root are the lecturer's own:

- `tcp_server.c` — minimal sequential server (one read, print, close).
- `tcp_client.c` — minimal client (send one string, exit).

The Phase 1 code (`server.c`, `client.c`) is a direct evolution of
these. Same headers, same style, same `erro()` helper, same
Portuguese error wording. The structure is extended with credential
checking (F3) and a command dispatch (F4); the code is not rewritten
from scratch and no libraries or patterns beyond what the lecturer
showed in class are introduced. The single deliberate addition is
`SO_REUSEADDR`, justified in the source by the practical need to
restart the server between defense tests.

---

## 2. Phase 1 deliverables

Four sub-tasks. F1 and F2 are documentation; F3 and F4 are code.

| ID | Task                                | Format                          |
|----|-------------------------------------|---------------------------------|
| F1 | Mockups (block diagrams, flows, UI) | 6 PNG files in `mockups/`       |
| F2 | Comprehensive report                | `.docx`, A4                     |
| F3 | Simple authentication               | C source (`server.c`, `client.c`) |
| F4 | Echo & info retrieval               | C source (`server.c`, `client.c`) |

### F3 — Simple authentication

The client connects, sends `LOGIN <user> <pass>`, and the server
checks the credentials against a local file `users.txt`. On success
the connection stays open so F4 commands can follow. On failure the
server replies `FAIL` and closes the socket.

### F4 — Echo and info

Once authenticated, the client can send three commands:

- `ECHO <text>` → server replies `ECHO_RESP <text>`.
- `GET_INFO` → server replies with version, uptime, and number of
  registered users.
- `QUIT` → server replies `BYE` and closes.

---

## 3. The protocol — full specification

Text-based, line-oriented, **one command per line, terminated by
`\n`**. Both directions follow the same framing. Every response
starts with an uppercase keyword token (`OK`, `FAIL`, `ECHO_RESP`,
`INFO`, `BYE`, `ERR`) so the client can dispatch with a single
`strncmp`.

### 3.1 Client → server

| Stage  | Request line              | Notes |
|--------|---------------------------|-------|
| login  | `LOGIN <user> <pass>`     | Must be the **first** command on every fresh connection. No spaces in username or password. |
| op     | `ECHO <text>`             | Available only after `LOGIN`. `<text>` may include spaces. |
| op     | `ECHO`                    | Bare form. Server replies with empty payload. |
| op     | `GET_INFO`                | No arguments. |
| op     | `QUIT`                    | Server replies `BYE` then closes. |

### 3.2 Server → client

| Reply               | When                                  | Example |
|---------------------|---------------------------------------|---------|
| `OK Welcome, <u>`   | Login succeeded                       | `OK Welcome, alice` |
| `FAIL <reason>`     | Login failed; server closes           | `FAIL Invalid credentials` |
| `ECHO_RESP <text>`  | Reply to `ECHO`                       | `ECHO_RESP Hello World` |
| `INFO …`            | Reply to `GET_INFO`                   | `INFO version="C-Cord v0.1 (Fase 1)" uptime_seconds=42 registered_users=4` |
| `BYE`               | Reply to `QUIT`, server then closes   | `BYE` |
| `ERR <reason>`      | Unknown command after login           | `ERR Unknown command (try ECHO, GET_INFO, QUIT)` |

### 3.3 State machine

```
  ┌────────────┐  LOGIN ok    ┌──────────────────┐  QUIT / EOF
  │ UNAUTH'D   │ ───────────▶ │ AUTHENTICATED    │ ────────────▶ closed
  │ (only      │  LOGIN fail  │ (ECHO, GET_INFO, │
  │  LOGIN)    │ ─────────────┘  QUIT allowed)   │
  └────────────┘    closed     └──────────────────┘
```

Two states per connection. Anything other than `LOGIN` while
UNAUTH'D → `FAIL Not authenticated. LOGIN first.` and close.
Anything not in {ECHO, GET_INFO, QUIT} while AUTH'D → `ERR …` and
stay connected.

### 3.4 Invariants

1. Every line is `\n`-terminated.
2. Server speaks only in response to a client request.
3. The server closes the connection after `FAIL` (login failure),
   after `BYE`, and on read error.
4. Response keywords are stable: `OK` = success, `FAIL` = terminal
   failure, `ERR` = command rejected but session stays open.

---

## 4. Architectural decisions

### 4.1 Language: C, matches the lecturer's starter

The lecturer provided `tcp_server.c` and `tcp_client.c` in C. The
Phase 1 code is in C, compiled with `gcc -Wall`, no extra libraries.

### 4.2 Transport: TCP, matches the starter

`SOCK_STREAM`. TCP gives ordered reliable delivery; UDP would require
reimplementing that on top.

### 4.3 Concurrency: `fork()`, matches the starter

The starter `tcp_server.c` uses `fork()` per accepted client. The
Phase 1 server keeps that exact pattern.

### 4.4 Protocol shape: line-based ASCII, `\n`-terminated

Debuggable with `nc` or `printf`. Easy to read during the live demo.

### 4.5 Credential storage: flat file `users.txt`

Format `username:password`, one per line. Comments start with `#`.
The project specification calls for "a local file"; the format
matches that wording. Passwords are stored in clear text per the
spec.

### 4.6 The one addition beyond the starter: `SO_REUSEADDR`

The starter does not set this. The Phase 1 server does, in `main()`,
with a comment explaining the reason: without it, restarting the
server within ~60 seconds fails with `Address already in use` while
the previous socket sits in `TIME_WAIT`.

### 4.7 What is deliberately not done

- No threads, no mutexes.
- No `select()` / `poll()` / `epoll()`.
- No TLS, encryption, or hashing.
- No external libraries.
- No `static` keyword on helpers (the starter doesn't use it).

---

## 5. Coding standards

### 5.1 Style — matches the lecturer's starter

- Indentation: tabs.
- Braces: K&R — opening brace on the same line.
- Error messages: Portuguese (`"na funcao socket"`, `"Nao consegui
  obter endereco"`).
- No `static` on helpers.
- Header comment per file with build and run commands.

### 5.2 Safety patterns

```c
/* String formatting -> snprintf, never sprintf */
snprintf(out, BUF_SIZE, "OK Welcome, %s\n", username);

/* sscanf with width specifiers -> never bare %s */
sscanf(input, "%255s %255s", user, pass);

/* read() bounded by BUF_SIZE - 1, then null-terminate */
n = read(fd, buffer, BUF_SIZE - 1);
if (n <= 0) { /* EOF or error */ }
buffer[n] = '\0';

/* fopen() always paired with fclose() */
FILE *f = fopen(path, "r");
if (f == NULL) return 0;
/* …use f… */
fclose(f);
```

### 5.3 Comments — rationale, not narration

Every non-obvious line needs a comment explaining the choice.

---

## 6. File layout

```
ccord/
├── CLAUDE.md                    # this file
├── ROLES.md                     # per-member task list
├── CODE_WALKTHROUGH.md          # line-by-line code reference
│
├── tcp_server.c                 # lecturer's starter (reference)
├── tcp_client.c                 # lecturer's starter (reference)
├── server.c                     # Phase 1 server (F3 + F4)
├── client.c                     # Phase 1 client (F3 + F4)
├── users.txt                    # local user database
│
├── F2_Report_CCord_Phase1.docx  # the report
└── mockups/                     # the 6 PNG diagrams
```

---

## 7. Build, run, and test

### 7.1 Build (zero warnings required)

```bash
gcc -Wall -o server server.c
gcc -Wall -o client client.c
```

### 7.2 Manual run

```bash
# Terminal 1
./server
# [server] C-Cord v0.1 (Fase 1) a escuta no porto 9000

# Terminal 2
./client 127.0.0.1
```

### 7.3 Scripted tests

```bash
# T1 happy path
printf 'alice\nwonderland\necho Hello\ninfo\nquit\n' | ./client 127.0.0.1

# T2 invalid login
printf 'alice\nWRONG\n' | ./client 127.0.0.1

# T3 pre-login command via nc
printf 'GET_INFO\n' | nc 127.0.0.1 9000

# T4 unknown command after login
printf 'admin\nadmin123\nFOOBAR\nquit\n' | ./client 127.0.0.1

# T5 custom port arg
printf 'bob\nbuilder\necho hello\nquit\n' | ./client 127.0.0.1 9000

# T6 two clients in parallel
(printf 'alice\nwonderland\necho one\nquit\n' | ./client 127.0.0.1) &
(printf 'bob\nbuilder\necho two\nquit\n'      | ./client 127.0.0.1) &
wait
```

### 7.4 Sample `users.txt`

```
# username:password
alice:wonderland
bob:builder
admin:admin123
ipg:cybersec2026
```

---

## 8. Acceptance criteria

1. `gcc -Wall -o server server.c` produces zero warnings.
2. `gcc -Wall -o client client.c` produces zero warnings.
3. The six tests in §7.3 produce the expected replies in §3.2.
4. `LOGIN` with a non-existent user returns `FAIL Invalid
   credentials` and the server closes the connection.
5. `GET_INFO` before `LOGIN` returns `FAIL Not authenticated` and
   the server closes the connection.
6. Unknown command after `LOGIN` returns `ERR …` and the server
   stays connected.
7. Two clients can be logged in simultaneously.
8. Every non-obvious line has a comment explaining the choice.
9. The `tcp_server.c` / `tcp_client.c` starter files are unchanged.

---

## 9. Edge cases

| Scenario                                          | Expected |
|---------------------------------------------------|----------|
| `LOGIN` with only a username                      | `FAIL Usage: LOGIN <user> <pass>`, server closes. |
| 10-KB long `LOGIN` line                           | `read` truncates; `sscanf` with `%255s` parses safely or fails; server replies `FAIL …`, closes. |
| Client connects then immediately closes           | Child exits cleanly. |
| `users.txt` deleted while server running          | Next `LOGIN` returns `FAIL Invalid credentials`. Server stays up. |
| `users.txt` with Windows line endings             | `rtrim()` handles both `\n` and `\r`. |
| Two clients log in as `alice` at the same time    | Both succeed independently. |
| `ECHO` with embedded newlines                     | Phase 1 does not escape; second line treated as new command. |
| `LOGIN alice wonderland extra ignored`            | `sscanf` reads two fields, login succeeds. |
| Empty line after login                            | Server ignores silently. |

---

## 10. Glossary

| Term              | Definition |
|-------------------|------------|
| **socket**        | Kernel handle for a network endpoint. |
| **bind**          | Associate a socket with a local (address, port). |
| **listen**        | Mark a socket as accepting incoming connections. |
| **accept**        | Pull the next pending connection off the kernel queue. |
| **fork**          | Duplicate the current process; returns 0 in child, child PID in parent. |
| **zombie**        | Exited child whose parent has not called `wait()`. |
| **`SIGCHLD`**     | Signal sent to parent when a child exits. |
| **`SO_REUSEADDR`** | Socket option allowing immediate re-bind to a port in TIME_WAIT. |
| **`TIME_WAIT`**   | TCP state held by the side that closed first; lasts ~60s. |
| **byte order**    | x86 is little-endian; network is big-endian. `htons`/`htonl` convert. |
| **`INADDR_ANY`**  | `0.0.0.0` — bind on every interface. |
| **EOF on socket** | `read()` returns 0; peer closed cleanly. |

---

## 11. Hard rules

- Stay close to the lecturer's starter style and tooling.
- The only addition not in the starter is `SO_REUSEADDR`, and it's
  commented.
- Zero warnings with `-Wall`.
- Portuguese error messages.
- Tabs, not spaces.
- No external libraries.
- No future-phase code or comments.
- `users.txt` ships with sample-only credentials.

End of brief.
