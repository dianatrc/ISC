import socket

SERVER_HOST = "isc2026.root.sx"
SERVER_PORT = 11022

s = socket.create_connection((SERVER_HOST, SERVER_PORT))

server = s.makefile("rw", buffering=1)

def get_blocks(payload):
        payload_hex = payload.hex() + "\n"  # encode as a hex string (as the server expects)
        server.write(payload_hex)   # send to server
        server.flush()
        answer = server.readline().strip()  # read response (one line)
        blocks = answer.split() # split response into individual blocks
        return blocks

flag = b""

while True:
        i = len(flag)   # next byte index
        num_block = i // 16     # which 16-byte block the byte falls into
        padding_length = 15 - (i % 16)

        padding =  b"A" * padding_length    # padding prefix

        # encrypt just the padding, to get target_block
        target_blocks = get_blocks(padding)
        target_block = target_blocks[1 + num_block]
        found = None

        # every printable ASCII character
        for c in range(32, 127):
                test_payload = (padding + flag) + bytes([c])
                test_blocks = get_blocks(test_payload)
                test_block = test_blocks[1 + num_block]

                # character matched
                if test_block == target_block:
                        found = c
                        break
        # no character matched
        if found is None:
                print("found is None!")
                break;

        flag += bytes([found])

        # stop when we find '}' character
        if flag.endswith(b"}"):
                break

print("flag: ", flag.decode())

s.close()
