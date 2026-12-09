import sys
import socket
try:
    with open("/proc/self/comm", "w") as f:
        f.write("mp_net_" + sys.argv[1])
except OSError:
    pass
port = 39000 + int(sys.argv[2])
n = int(sys.argv[3])
addr = socket.getaddrinfo("127.0.0.1", port)[0][-1]
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
r.bind(addr)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sent = 0
for i in range(n):
    s.sendto(b"x", addr)
    sent += 1
    if i % 32 == 31:
        r.settimeout(0)
        try:
            while True:
                r.recv(16)
        except OSError:
            pass
print(sent)
