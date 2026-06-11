# CODE_WALKTHROUGH.md
## Line-by-line guide to `server.c` and `client.c` — Phase 1

> This is the code reference used by the Development team
> (Anıl and Edson) when defending the implementation. Read once
> cover-to-cover before the defense and keep it open as a reference
> on the day.

---

## Table of contents

- [§0 The 30-second mental model](#0-the-30-second-mental-model)
- [§1 How the code relates to `tcp_server.c` / `tcp_client.c`](#1-how-the-code-relates-to-tcp_serverc--tcp_clientc)
- [§2 `server.c` — section by section](#2-serverc--section-by-section)
- [§3 `client.c` — section by section](#3-clientc--section-by-section)
- [§4 Code-level reference Q&A](#4-code-level-reference-qa)
- [§5 "What if we remove this?" — removal experiments](#5-what-if-we-remove-this--removal-experiments)
- [§6 Quick-reference cheat sheet](#6-quick-reference-cheat-sheet)

---

## §0 The 30-second mental model

> **Server.** One process binds TCP port 9000, calls `listen`, and
> loops on `accept`. For every accepted connection it calls
> `fork()`. The forked child handles that one client until it
> disconnects, then exits. Same shape as `tcp_server.c`; the
> difference is that `process_client` does a full conversation
> (login, then commands) instead of a single `read`.
>
> **Client.** Connects to the server, prompts for username and
> password, sends `LOGIN`, and if the server replies `OK` enters a
> simple read-eval-print loop: read a command from the keyboard,
> send it, print the server's reply, loop. Same shape as
> `tcp_client.c`; the difference is repeated `read`/`write` calls
> instead of one `write` and exit.

---

## §1 How the code relates to `tcp_server.c` / `tcp_client.c`

The lecturer provided two files in class. The Phase 1 code extends
them rather than replacing them.

### Kept identical from `tcp_server.c`

- The `#include` list (with `<time.h>` added).
- `bzero` to clear `sockaddr_in`.
- `htonl(INADDR_ANY)` and `htons(SERVER_PORT)`.
- The error helper `erro(char *msg)` — identical signature, body,
  and wording.
- Portuguese error messages.
- The `socket / bind / listen / accept / fork` pattern in `main()`.
- The `int client_addr_size` declaration (not `socklen_t`).
- Forward declarations of helpers without `static`.

### Added on top of the server starter

1. **`SO_REUSEADDR`.** Justification in the source comment: lets
   the server be restarted immediately during testing without
   waiting for `TIME_WAIT`.
2. **A real `process_client`.** A while-loop reading commands one
   line at a time, dispatched according to whether the client is
   authenticated.
3. **The credential checker** `check_credentials()`. Reads
   `users.txt` line by line, splits on `:`, returns 1 on match.
4. **Two F4 helpers**: a `GET_INFO` builder using `time()` and
   `count_users()`.
5. **`rtrim()`** to strip `\n` and `\r` from `fgets` output.
6. **One `time_t server_start_time`** global, captured in `main()`,
   inherited by every child.

### Kept identical from `tcp_client.c`

- The `#include` list (no additions).
- `gethostbyname()` for host resolution.
- `bzero` + `sockaddr_in` setup.
- The error helper `erro()`.
- Portuguese error messages.
- `strcpy(endServer, argv[1])`.
- The `socket / connect` pattern.

### Added on top of the client starter

1. **An interactive loop** instead of one `write` and exit.
2. **Optional port argument** (`argv[2]` defaults to 9000 if absent).
3. **A `read_line()` helper** for `stdin` input.
4. **Aliasing**: `echo`/`info`/`quit` on the keyboard map to
   `ECHO`/`GET_INFO`/`QUIT` on the wire.

---

## §2 `server.c` — section by section

### §2.1 Includes

```c
#include <sys/socket.h>     /* socket, bind, listen, accept, setsockopt */
#include <sys/types.h>      /* older POSIX types */
#include <netinet/in.h>     /* sockaddr_in, INADDR_ANY, htons, htonl */
#include <unistd.h>         /* close, read, write, fork */
#include <stdlib.h>         /* exit */
#include <stdio.h>          /* printf, snprintf, fopen, fgets, fclose */
#include <netdb.h>          /* kept from starter */
#include <string.h>         /* strcmp, strncmp, strchr, strlen, strncpy, bzero */
#include <time.h>           /* time() and time_t */
```

Eight of these are identical to the starter. `<time.h>` is added
for `time()` in `GET_INFO`.

### §2.2 Constants

```c
#define SERVER_PORT  9000
#define BUF_SIZE     1024
#define MAX_LINE     256
#define USERS_FILE   "users.txt"
#define VERSION      "C-Cord v0.1 (Fase 1)"
```

- `SERVER_PORT` is unprivileged (>1023), no `sudo` needed.
- `BUF_SIZE` bounds every `read` and every `write`.
- `MAX_LINE` is the cap on a single line from `users.txt` and on
  the username/password fields parsed by `sscanf`.
- `USERS_FILE` is relative — the server reads it from its working
  directory.

### §2.3 The one global

```c
time_t server_start_time;
```

Captured in `main()`, inherited by every forked child because
`fork()` duplicates the parent's memory. `GET_INFO` reports total
server uptime, not per-connection uptime.

### §2.4 Forward declarations

```c
void process_client(int fd);
void erro(char *msg);
int  check_credentials(char *user, char *pass);
int  count_users(void);
void rtrim(char *s);
```

No `static` keyword — matches the starter's style.

### §2.5 `main()` — listening loop

Identical to the starter except for two added lines and a startup
print.

```c
server_start_time = time(NULL);
```

Captured once at startup. Every child inherits this value.

```c
bzero((void *) &addr, sizeof(addr));
addr.sin_family      = AF_INET;
addr.sin_addr.s_addr = htonl(INADDR_ANY);
addr.sin_port        = htons(SERVER_PORT);
```

- `bzero` zeroes the whole struct, including the `sin_zero[8]`
  padding.
- `AF_INET` = IPv4.
- `INADDR_ANY` = `0.0.0.0` = bind on every interface.
- `htonl` / `htons` convert to network byte order (big-endian).

```c
if ((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0)
    erro("na funcao socket");
```

- `AF_INET` — IPv4 family.
- `SOCK_STREAM` — TCP (reliable, ordered, byte-stream).
- `0` — let the kernel pick the default protocol for this socket
  type (TCP for `SOCK_STREAM`).

```c
setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
```

The one addition. Without it, restarting the server within 60
seconds fails with `Address already in use` because the previous
socket is in `TIME_WAIT`.

```c
bind(fd, (struct sockaddr*)&addr, sizeof(addr));
listen(fd, 5);
```

- `bind` ties the socket to (address, port).
- `listen` marks it as passive. The `5` is the kernel's queue
  depth for pending connections.

```c
while (1) {
    client_addr_size = sizeof(client_addr);
    client = accept(fd, (struct sockaddr *)&client_addr,
                    (socklen_t *)&client_addr_size);
    if (client > 0) {
        if (fork() == 0) {
            close(fd);
            process_client(client);
            exit(0);
        }
        close(client);
    }
}
```

The accept-fork loop, identical to the starter:

- `accept` blocks until a client connects. Returns a brand-new
  socket for that connection; the listening socket is untouched.
- `fork` duplicates the process. Returns 0 in the child and the
  child's PID in the parent.
- **Child**: closes the listening socket, runs `process_client`,
  exits.
- **Parent**: closes the client socket and loops back to `accept`.

### §2.6 `process_client()` — the state machine

The function that most differs from the starter. The starter
version does one `read` and closes; this version does a full
conversation.

```c
int  authenticated = 0;
char username[MAX_LINE];
username[0] = '\0';
```

Per-connection state, on the stack of this child process.

```c
while ((nread = read(client_fd, buffer, BUF_SIZE - 1)) > 0) {
    buffer[nread] = '\0';
    rtrim(buffer);
```

The read loop:
- `read` is bounded by `BUF_SIZE - 1`, leaving room for `\0`.
- Returns **>0** with bytes read, **0** on clean EOF, or **<0** on
  error. Either of the latter exits the loop.

#### State 1 — not yet authenticated

```c
if (strncmp(buffer, "LOGIN ", 6) == 0) {
    char user[MAX_LINE], pass[MAX_LINE];
    if (sscanf(buffer + 6, "%255s %255s", user, pass) == 2) {
        if (check_credentials(user, pass)) {
            authenticated = 1;
            ...
```

- `strncmp("LOGIN ", 6)` requires the literal prefix `LOGIN ` with
  a trailing space — `LOGINX alice pass` would not match.
- `sscanf` with `%255s` caps the field width. Without it, a long
  input could overflow `user[256]`.
- `sscanf` returns the number of fields parsed. Requiring `== 2`
  rejects `LOGIN alice` and `LOGIN`.

```c
} else {
    write(client_fd, "FAIL Usage: LOGIN <user> <pass>\n", 32);
    break;
}
```

The `break` exits the read loop; control falls through to
`close(client_fd)` at the function tail.

```c
} else {
    write(client_fd, "FAIL Not authenticated. LOGIN first.\n", 37);
    break;
}
```

Any non-LOGIN command while not authenticated → reject and close.

#### State 2 — authenticated

```c
if (strncmp(buffer, "ECHO ", 5) == 0) {
    snprintf(out, BUF_SIZE, "ECHO_RESP %s\n", buffer + 5);
    write(client_fd, out, strlen(out));
```

`ECHO <text>` — the prefix match is `ECHO ` (with space). Without
the space, `ECHOLALIA` would match.

```c
} else if (strcmp(buffer, "ECHO") == 0) {
    write(client_fd, "ECHO_RESP \n", 11);
```

Bare `ECHO`.

```c
} else if (strcmp(buffer, "GET_INFO") == 0) {
    long uptime = (long)(time(NULL) - server_start_time);
    int  users  = count_users();
    snprintf(out, BUF_SIZE,
        "INFO version=\"%s\" uptime_seconds=%ld registered_users=%d\n",
        VERSION, uptime, users);
    write(client_fd, out, strlen(out));
```

- `time(NULL)` is seconds since Unix epoch, cast to `long` to
  match `%ld`.
- `count_users()` re-reads the file every call.

```c
} else if (strcmp(buffer, "QUIT") == 0) {
    write(client_fd, "BYE\n", 4);
    break;
```

Reply first, then exit the loop (which `close`s the socket).

```c
} else if (buffer[0] == '\0') {
    continue;
```

Empty line — ignore.

```c
} else {
    write(client_fd,
        "ERR Unknown command (try ECHO, GET_INFO, QUIT)\n", 47);
}
```

`ERR` stays connected. `FAIL` would have closed.

### §2.7 `check_credentials()` — F3

```c
f = fopen(USERS_FILE, "r");
if (f == NULL) {
    printf("[server] nao consigo abrir %s\n", USERS_FILE);
    fflush(stdout);
    return 0;
}
```

If the file is missing, every login fails. The server keeps running.

```c
while (fgets(line, MAX_LINE, f) != NULL) {
    rtrim(line);
    if (line[0] == '\0' || line[0] == '#') continue;
    sep = strchr(line, ':');
    if (sep == NULL) continue;
    *sep = '\0';
    if (strcmp(line, user) == 0 && strcmp(sep + 1, pass) == 0) {
        ok = 1; break;
    }
}
```

For each line:
1. `fgets` reads up to `MAX_LINE - 1` bytes.
2. `rtrim` removes `\n` and `\r`.
3. Empty lines and `#` comments → skip.
4. Find the `:` separator.
5. Split in place by writing `\0` over the `:`. After this, the
   start of `line` is the username and `sep + 1` is the password.
6. `strcmp` both. Either mismatches → loop continues.

### §2.8 `count_users()`

Same shape as `check_credentials`, but counts instead of comparing.
Called by `GET_INFO`.

### §2.9 `rtrim()`

```c
while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) {
    s[n - 1] = '\0';
    n--;
}
```

Walks backwards from the end and chops `\n` and `\r`. Handles
Unix (`\n`), DOS (`\r\n`), and old Mac (`\r`).

### §2.10 `erro()`

Identical to the starter. Uses `printf` (not `perror`) and exits
with `-1`.

---

## §3 `client.c` — section by section

### §3.1 Argument parsing

```c
if (argc < 2 || argc > 3) {
    printf("Uso: %s <host> [port]\n", argv[0]);
    exit(-1);
}
strcpy(endServer, argv[1]);
port = (argc == 3) ? atoi(argv[2]) : DEFAULT_PORT;
```

Host is required, port is optional. `strcpy` matches the starter.

### §3.2 Hostname resolution

```c
if ((hostPtr = gethostbyname(endServer)) == 0)
    erro("Nao consegui obter endereco");
```

`gethostbyname` is the older API that the starter uses.

### §3.3 Connect

```c
bzero((void *) &addr, sizeof(addr));
addr.sin_family      = AF_INET;
addr.sin_addr.s_addr = ((struct in_addr *)(hostPtr->h_addr))->s_addr;
addr.sin_port        = htons((short) port);

socket(AF_INET, SOCK_STREAM, 0);
connect(fd, (struct sockaddr *)&addr, sizeof(addr));
```

Standard client-side handshake — same as the starter, except
`port` comes from `argv[2]` (with a default).

### §3.4 Login phase

```c
printf("username: ");  fflush(stdout);
read_line(user, sizeof(user));
printf("password: ");  fflush(stdout);
read_line(pass, sizeof(pass));

snprintf(out, BUF_SIZE, "LOGIN %s %s\n", user, pass);
write(fd, out, strlen(out));
```

Prompt, send.

```c
n = read(fd, buf, BUF_SIZE - 1);
buf[n] = '\0';
rtrim(buf);
printf("[server] %s\n", buf);

if (strncmp(buf, "OK", 2) != 0) {
    close(fd);
    return 1;
}
```

Wait for the reply, print it, and decide whether to continue based
on whether it starts with `OK`.

### §3.5 Command loop

```c
if (strncmp(line, "echo ", 5) == 0) {
    snprintf(out, BUF_SIZE, "ECHO %s\n", line + 5);
} else if (strcmp(line, "echo") == 0) {
    snprintf(out, BUF_SIZE, "ECHO\n");
} else if (strcmp(line, "info") == 0) {
    snprintf(out, BUF_SIZE, "GET_INFO\n");
} else if (strcmp(line, "quit") == 0 || strcmp(line, "exit") == 0) {
    snprintf(out, BUF_SIZE, "QUIT\n");
} else {
    snprintf(out, BUF_SIZE, "%.1020s\n", line);
}
```

User-friendly aliases mapped to wire commands. The `%.1020s` in
the catch-all prevents a truncation warning from gcc.

```c
write(fd, out, strlen(out));
n = read(fd, buf, BUF_SIZE - 1);
```

Send, read reply, print, loop. If `read` returns ≤ 0 the server
closed and the loop breaks.

---

## §4 Code-level reference Q&A

### Network and sockets

**Q: Why TCP and not UDP?**
TCP gives ordered, reliable delivery. The protocol is line-oriented
and order-sensitive — `LOGIN`'s reply must arrive before any
command reply. UDP would force reimplementing reliability and
ordering on top.

**Q: What's `AF_INET` versus `PF_INET`?**
Historically `PF_INET` was the protocol family, `AF_INET` was the
address family. In modern POSIX they're the same integer.

**Q: What does `htons` do, and why?**
Converts a 16-bit value from host byte order to network byte order
(big-endian). x86 is little-endian; the network is big-endian.

**Q: What is `INADDR_ANY`?**
`0.0.0.0` — bind on every available network interface.

**Q: What's the `5` in `listen(fd, 5)`?**
The kernel's backlog — how many pending connections can sit in the
queue.

**Q: What's the difference between `accept` and `connect`?**
Server vs client side of the three-way handshake. `accept` returns
a new socket for the specific connection. `connect` initiates the
handshake.

**Q: Why check the return value of every system call?**
Any of them can fail. Unchecked failures cause confusing
downstream bugs.

### Concurrency

**Q: Why does the child close `fd` (the listening socket)?**
The child doesn't need to accept new connections. Closing prevents
accidental accepts and frees the file descriptor.

**Q: What happens in the parent immediately after `fork()`?**
The parent closes its copy of the client socket and loops back to
`accept`.

**Q: What's a zombie process?**
A child that has exited but whose parent has not called `wait()`
on it leaves a process-table entry called a zombie. The current
code does not handle this — for a short demo this is acceptable
and documented in the risk register.

### Safety

**Q: How is the code protected from buffer overflows?**
Three things: (1) every `read` is sized to `BUF_SIZE - 1` with a
manual null-terminator. (2) `sscanf` uses `%255s` width specifiers.
(3) Output uses `snprintf` (bounded), never `sprintf` (unbounded).

**Q: Why are passwords stored in clear text?**
The Phase 1 specification says "checks a local file to grant
access" — no hashing is requested. Documented as a known
limitation in the risk register.

**Q: What stops a 10-KB LOGIN line from breaking anything?**
`read` reads at most `BUF_SIZE - 1` bytes. `sscanf` with `%255s`
caps each parsed field. The line either parses two valid fields
or the function replies `FAIL`.

### File handling

**Q: Why re-read `users.txt` on every login instead of caching?**
Simplicity. No cache-invalidation logic. The cost is O(n) per
login, which for a small user base is microseconds.

**Q: What if `users.txt` is missing?**
`fopen` returns NULL. The server logs the error and every login
fails. The server stays up.

### Protocol

**Q: Why text-based instead of binary?**
Debuggability. The protocol can be tested with `nc`, `printf`,
shell here-docs.

**Q: Why one command per line?**
Newline is the simplest framing on a byte stream.

---

## §5 "What if we remove this?" — removal experiments

The professor's favourite question pattern. Eight things to be
ready for.

### `setsockopt(... SO_REUSEADDR ...)`

**Remove it →** kill the server, restart within ~60 s, the second
`bind` fails with `Address already in use` because the previous
socket is in `TIME_WAIT`.

### `close(fd)` in the child after `fork`

**Remove it →** the child holds an extra reference to the
listening socket. File descriptor leak per connection.

### `close(client)` in the parent after `fork`

**Remove it →** the parent leaks one file descriptor per accepted
client. After ~1024 clients the parent's `accept` calls start
failing.

### `bzero(&addr, sizeof(addr));`

**Remove it →** `addr` is on the stack with uninitialised bytes.
Some kernels reject `bind` with `EINVAL` when the `sin_zero[8]`
padding isn't zero.

### `%255s` width in `sscanf`

**Remove it →** classic stack buffer overflow. A client sending
`LOGIN AAAA…(1000 A's)… bob` writes past the end of `user[256]`,
corrupting the stack and crashing the child.

### `authenticated = 0` and the state check

**Remove it →** any client could send `ECHO`, `GET_INFO`, `QUIT`
without ever logging in. F3 as a task no longer exists.

### `rtrim()` after `read`

**Remove it →** the `\n` at the end of the line stays inside the
buffer. `strcmp(buffer, "GET_INFO")` then fails because the
buffer actually contains `"GET_INFO\n"`. The command dispatch
breaks for exact-match cases.

### `fflush(stdout)` after the startup message

**Remove it →** if stdout is redirected, the buffered output may
not appear until the buffer fills or the process exits.

---

## §6 Quick-reference cheat sheet

### Header → function map

| Header              | Functions used |
|---------------------|---------------|
| `<sys/socket.h>`    | `socket`, `bind`, `listen`, `accept`, `setsockopt`, `connect` |
| `<netinet/in.h>`    | `sockaddr_in`, `htons`, `htonl`, `INADDR_ANY` |
| `<unistd.h>`        | `close`, `read`, `write`, `fork` |
| `<stdlib.h>`        | `exit`, `atoi` |
| `<stdio.h>`         | `printf`, `snprintf`, `fopen`, `fgets`, `fclose`, `fflush` |
| `<string.h>`        | `strcmp`, `strncmp`, `strchr`, `strlen`, `strncpy`, `bzero`, `strcpy` |
| `<time.h>`          | `time`, `time_t` |
| `<netdb.h>`         | `gethostbyname`, `hostent` (client only) |
| `<sys/types.h>`     | older POSIX type definitions |

### Numbers worth memorising

| Constant         | Value | Why |
|------------------|-------|-----|
| `SERVER_PORT`    | 9000  | Unprivileged; no `sudo` needed. |
| `BUF_SIZE`       | 1024  | Bounds every `read` and `write`. |
| `MAX_LINE`       | 256   | Cap on lines from `users.txt` and on sscanf fields. |
| `listen` backlog | 5     | From the starter. |
| `sscanf` width   | 255   | One less than `MAX_LINE` to leave room for `\0`. |

### Final advice for defense day

1. Memorise §0 — the 30-second mental model.
2. Compile clean with `-Wall` on the demo laptop the morning of.
3. Run the six tests in `CLAUDE.md` §7.3 the night before.
4. Bring a printed copy of this walkthrough plus `server.c` and
   `client.c`.
5. If asked something unfamiliar: "Não tenho a certeza — o que
   percebo é X, mas gostaria de verificar."
