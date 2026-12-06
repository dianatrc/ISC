# Introduction to Cybersecurity
## Tararache Diana-Cristina

## **Task 1: ecb-oracle/**
The service encrypts `nonce || message || flag` using AES-128 in ECB mode. Because ECB encrypts every 16-byte block separately and always produces the same output for the same 16-byte input, I recovered the flag one character at a time using a Python script (`solution_ecb_oracle.py`):
- **Keep one connection open:** The server generates a new AES key every time you reconnect, so I kept a single socket open during the whole script.
- **Line up the blocks:** The first 16-byte block is the random `nonce`, so my input starts in the second block (index = 1). By sending a specific number of `'A'` characters (`15 - (len(flag) % 16)`), I pushed the next unknown character of the flag into the very last byte of a 16-byte block.
- **Guess one byte at a time:** I saved the target ciphertext block, then tried appending every printable ASCII character (`bytes([c])`) to my `padding + flag` string until the encrypted block matched the target block. Once it matched, I knew I had found the right character and moved on to the next one until hitting `}`.

## **Task 2: sudopivot/**
To get the root flag, I pivoted through two accounts on the server:
- **Find the handover note:** After logging in via SSH as `intern` using the provided `id_rsa` key, I checked `.bash_history` and found a reference to `/srv/handover/onboarding.md`, which contained the temporary password for the `deployer` user.
- **Switch to `deployer`:** I switched accounts using `su - deployer` and ran `sudo -l` to check what commands can be run with elevated privileges, finding `(root) NOPASSWD: /usr/bin/tar`.
- **Escalate to `root` via GTFOBins:** Using a standard GTFOBins technique for `tar` (abusing its checkpoint action feature to execute a shell), I obtained a `root` shell and read the flag from `/root/flag.txt`.

## **Task 3: fmt-ticket/**
The program passes user input directly to `printf(line)` instead of `printf("%s", line)`, which is a classic format string vulnerability. Because the binary is a 32-bit with no PIE (meaning the memory addresses stay fixed), I exploited this vulnerability and overwrote a function pointer, calling a hidden function that prints the flag using a Python script (`solution_fmt_ticket.py`):
- **Find the stack offset:** By sending a ticket with `"AAAA..."` followed by `%1$p %2$p ...`, I saw my own input (0x41414141) show up at position `8`, meaning offset=8 points directly to my input on the stack.
- **Find the target addresses:** Using `nm ticketdesk`, I found the fixed addresses of `kiosk_bots` (an array of function pointers called on every ticket) and `kiosk_reply` (a function that checks the ticket against a passcode and calls `show_flag()`).
- **Overwrite the function pointer:** I built a payload with `pwntools` (`fmtstr_payload`) to write the address of `kiosk_reply` into `kiosk_bots[0]`, replacing the default do-nothing bot.
- **Find the flag:** Since the kiosk prints its `service label` passcode at startup, I read and stored it, then, afterwards, sent the format string payload as the first ticket and the passcode as the second one, causing `kiosk_reply` to match it and call `show_flag()`.
- **Local vs. Remote execution:** Testing locally (run_on_my_computer = True) confirmed the hijack worked, returning `FakeFlag{th1s_1s_n0t_th3_r34l_0n3}` because the local directory lacks the real flag file; switching to remote retrieved the real flag.

## **Task 4: ai-relayd/**
The program has a heap buffer overflow: `OP_OPEN` truncates the channel window to 1 byte (`win = (uint8_t)len`), whereas `OP_DATA` writes a full 16-bit `len` into that buffer without bounds checking. Because the binary is 32-bit with no PIE (keeping function addresses fixed), I chained this overflow to leak the session secret and hijack a function pointer via an `exploit()` function added to `relay_client.py`:
- **Find the struct layout and constants:** From `handle_open`'s disassembly, sizeof(name) - 1 == 0x17, giving CHAN_NAME_LEN = 24. Each channel allocates [prompt buffer (window bytes)][struct bot_meta], placing `name`, `secret` and `handler` consecutively in memory. Using **gdb**, I also extracted g_magic and super_intelligence's address.
- **Open a minimal channel:** I sent `OP_OPEN` with 1-byte name, setting `channel_window_size = 1` so the prompt buffer is a single byte right before `bot_meta`.
- **Leak the session secret:** I sent an `OP_DATA` payload of 25 bytes, overflowing across `m->name` and wiping its NULL terminator without touching `secret` or `handler`. Calling `OP_INFO` then reads `name` until the next NULL byte, leaking the 4-byte `m->secret` right after it.
- **Hijack the handler:** I sent a second `OP_DATA` payload with g_magic in the first 4 bytes (which `handle_data()` passes as data to the handler), padding the first 25 bytes (matching the previous overflow), the leaked secret written back into `m->secret`, and super_intelligence's address written into `m->handler`.
- **Trigger the flag:** Right after the write, `handle_data()` calls "current->handler(current, current->buf, len)" - now pointing to `super_intelligence` - with a valid secret and magic value, calling `print_flag()`. Since print_flag() writes directly to stdout, I read raw bytes off the socket instead of parsing a reply frame.
- **Remote execution:** Running `python3 relay_client.py --exploit isc2026.root.sx 10035` retrieved the real flag.
