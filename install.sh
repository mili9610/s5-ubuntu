#!/bin/bash
# s5-ubuntu / 1.1.0. Keep this file in UTF-8 with LF line endings.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8
umask 077
if [ "$(id -u)" != 0 ]; then echo '请使用 root 或 sudo 运行。' >&2; exit 1; fi
[ -r /etc/os-release ] || { echo '缺少 /etc/os-release，无法识别系统。' >&2; exit 1; }
. /etc/os-release
if [[ ${ID:-} != ubuntu || ! ${VERSION_ID:-} =~ ^([0-9]{2})\.([0-9]{2})(\.[0-9]+)?$ ]]; then
    echo "检测到 ${PRETTY_NAME:-未知系统}，本脚本支持 Ubuntu 18.04 及以上版本。" >&2
    exit 1
fi
export S5_RELEASE="$VERSION_ID"
if (( 10#${BASH_REMATCH[1]} * 100 + 10#${BASH_REMATCH[2]} < 1804 )); then
    echo "检测到 Ubuntu $VERSION_ID，最低需要 18.04。" >&2
    exit 1
fi
if ! /usr/bin/python3 -I -c 'import secrets, typing, ipaddress, fcntl, tempfile, subprocess, hashlib' 2>/dev/null; then
    apt-get -o Acquire::ForceIPv4=true update
    apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends python3
fi
exec /usr/bin/python3 -I - "$0" "$@" <<'S5_PY'
import fcntl
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import string
import subprocess as sp
import sys
import tempfile
import time
from typing import NamedTuple

VERSION = '1.0.5'
SOURCE_SHA = 'e9d2ba3d2511e3d992368b6ce107788eede14ad5a33093cafb61811bcc459d94'
RELEASE_URL = 'https://github.com/3proxy/3proxy/releases/download/' + VERSION
# Upstream release asset name, SHA-256 of the .deb and of bin/3proxy.
RELEASE = {
    'amd64': ('x86_64', '40c7a0b1c96787585a87212ab9d3bd6903aae3cfb01b9522aec43d8e9dad2da9',
              '1c96349b8e76addab759ca2e26b56df920347ec68239ec73d3dd16be63a2f2bc'),
    'arm64': ('arm64', '94185a8ca01d5536e3e569b64b51145dd3f4535f400b38e7b1bd85aa942c0ea2',
              '0d04dd805d53edb6117f0b1c4c8121f8779816edb266beeb2ead21621dc621fe'),
}
ETC = Path('/etc/s5-ubuntu')
CONF = ETC / '3proxy.cfg'
BIN = Path('/usr/local/lib/s5-ubuntu/3proxy')
MANAGER = Path('/usr/local/sbin/s5')
SERVICE = 's5-ubuntu.service'
UNIT = Path('/etc/systemd/system') / SERVICE
FILES = (MANAGER, UNIT, BIN, CONF)
LETTERS = string.ascii_letters
ALNUM = LETTERS + string.digits
BLOCKED = ('0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,'
           '172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,'
           '198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/4,240.0.0.0/4')

class Config(NamedTuple):
    ip: str
    port: int
    user: str
    password: str
    tag: str

class Host(NamedTuple):
    release: tuple
    arch: str
    systemd: int
    glibc: tuple

    @property
    def build_local(self):
        return self.release < (22, 4) or self.glibc < (2, 34)

def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def run(*args, quiet=False, check=True, cwd=None):
    p = sp.run([str(a) for a in args], cwd=str(cwd) if cwd else None,
               stdout=sp.PIPE if quiet else None, stderr=sp.PIPE if quiet else None,
               encoding='utf-8', errors='replace', env=dict(os.environ, LC_ALL='C'))
    if check and p.returncode:
        raise RuntimeError(f'{args[0]} 运行失败 (code {p.returncode})。' +
                           ((p.stderr or p.stdout or '').strip()[-500:] if quiet else ''))
    return p

def out(*args):
    return run(*args, quiet=True).stdout.strip()

def unlink(path):
    try:
        path.unlink()
    except FileNotFoundError:
        pass

def atomic(path, data, mode):
    if isinstance(data, str):
        data = data.encode('utf-8')
    f = tempfile.NamedTemporaryFile(dir=str(path.parent), delete=False)
    tmp = Path(f.name)
    try:
        with f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        unlink(tmp)

def randstr(chars, n):
    return ''.join(secrets.choice(chars) for _ in range(n))

def username():
    return secrets.choice(LETTERS) + randstr(ALNUM, 9)

def password():
    while True:
        p = randstr(ALNUM, 24)
        if all(any(c in s for c in p) for s in (string.ascii_lowercase, string.ascii_uppercase, string.digits)):
            return p

def address():
    route = out('ip', '-4', 'route', 'get', '1.1.1.1')
    match = re.search(r'\bsrc\s+([0-9.]+)\b', route)
    ip = match.group(1) if match else None
    need(ip and ipaddress.IPv4Address(ip).is_global and not ipaddress.IPv4Address(ip).is_multicast,
         '未找到直连公网 IPv4。请检查 ip -4 addr 和 ip -4 route。本版不自动配置 NAT。')
    return ip

def validate(c):
    addr = ipaddress.IPv4Address(c.ip)
    need(addr.is_global and not addr.is_multicast and 20000 <= c.port <= 60000 and
         re.fullmatch('[A-Za-z][A-Za-z0-9]{9}', c.user) and re.fullmatch('[A-Za-z0-9]{24}', c.password)
         and re.fullmatch('[a-f0-9]{12}', c.tag), '配置参数异常，请检查本机配置。')

def render(c):
    validate(c)
    return (f'# s5-ubuntu-v1 {c.tag}\n'
            f'users {c.user}:CL:{c.password}\n'
            'auth strong\n'
            'deny * * * * BIND,UDPASSOC\n'
            f'deny * * {BLOCKED},{c.ip}/32\n'
            f'allow {c.user} * 0.0.0.0/0 * CONNECT\n'
            'deny *\n'
            f'socks -4 -u2 -p{c.port} -i{c.ip} -e{c.ip}\n')

def load():
    need(CONF.is_file() and not CONF.is_symlink(), '未找到受管配置。请检查安装状态。')
    data = CONF.read_text()
    tag = re.search(r'^# s5-ubuntu-v1 ([0-9a-f]{12})$', data, re.M)
    auth = re.search(r'^users (\w+):CL:(\w+)$', data, re.M)
    bind = re.search(r'^socks -4 -u2 -p(\d+) -i([0-9.]+) ', data, re.M)
    need(tag and auth and bind, '无法识别配置，保留现状。')
    c = Config(bind[2], int(bind[1]), auth[1], auth[2], tag[1])
    need(render(c) == data, '检测到手工修改的配置，未覆盖。')
    return c

def service_text(systemd):
    if systemd >= 247:
        credentials = f'LoadCredential=proxy.cfg:{CONF}\nExecStart={BIN} %d/proxy.cfg'
    else:
        # systemd opens the protected file before dropping privileges. 3proxy
        # reads stdin when it cannot reopen the supplied path as DynamicUser.
        credentials = f'StandardInput=file:{CONF}\nExecStart={BIN} {CONF}'
    restrict_suid = 'RestrictSUIDSGID=yes' if systemd >= 242 else ''
    return f"""[Unit]
Description=Single-user IPv4 SOCKS5 (s5-ubuntu)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
DynamicUser=yes
{credentials}
Restart=on-failure
RestartSec=4
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectControlGroups=yes
{restrict_suid}
RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
"""

def check_host():
    release = tuple(int(x) for x in os.environ['S5_RELEASE'].split('.')[:2])
    need(Path('/run/systemd/system').is_dir(), '需要使用 systemd 的 Ubuntu VPS。')
    arch = out('dpkg', '--print-architecture')
    need(arch in RELEASE, '当前支持 amd64 和 arm64。')
    version = re.search(r'^systemd\s+(\d+)', out('systemctl', '--version'))
    need(version and int(version[1]) >= 237, '需要 systemd 237 或更新版本。')
    glibc = tuple(int(x) for x in out('getconf', 'GNU_LIBC_VERSION').split()[-1].split('.')[:2])
    host = Host(release, arch, int(version[1]), glibc)
    mode = '本机源码构建' if host.build_local else '官方预编译包'
    print(f'Ubuntu {release[0]}.{release[1]:02d} · {arch} · systemd {host.systemd} · {mode}', flush=True)
    return host

def dependencies(host):
    wanted = ['ca-certificates', 'wget', 'iproute2', 'curl']
    if host.build_local:
        wanted.extend(['make', 'gcc', 'libc6-dev', 'tar', 'gzip'])
    else:
        ssl = 'libssl3t64' if host.release >= (24, 4) else 'libssl3'
        wanted.extend([ssl, 'libpcre2-8-0'])
    missing = [p for p in wanted if run('dpkg-query', '-W', '-f=' + '$' + '{Status}', p,
                                         quiet=True, check=False).stdout.strip() != 'install ok installed']
    if missing:
        apt = ('apt-get', '-o', 'Acquire::ForceIPv4=true')
        try:
            run(*apt, 'update')
            run(*apt, 'install', '--no-install-recommends', '-y', *missing)
        except RuntimeError as exc:
            raise RuntimeError('系统依赖安装失败，请检查 Ubuntu 软件源和该版本的维护状态。') from exc

def download(name, expected, dest):
    run('wget', '--no-config', '-4', '--https-only', '-nv', '-T', '25', '-t', '3',
        '-O', dest, RELEASE_URL + '/' + name)
    need(hashlib.sha256(dest.read_bytes()).hexdigest() == expected, '官方软件包校验未通过，终止安装。')

def build_binary(folder):
    name = '3proxy-' + VERSION
    package = folder / (name + '.tar.gz')
    download(package.name, SOURCE_SHA, package)
    run('tar', '--no-same-owner', '-xzf', package, '-C', folder)
    root = folder / name
    (root / 'bin').mkdir(exist_ok=True)
    print('正在为本机编译 3proxy，只生成主程序 …', flush=True)
    run('make', '-s', '-j1', '-C', 'src', '-f', '../Makefile.Linux',
        'WOLFSSL_CHECK=false', 'OPENSSL_CHECK=false', 'PCRE_CHECK=false',
        'PAM_CHECK=false', 'PLUGINS=', 'HTTPSRV=false', 'EXTRA_CFLAGS=-O2 -fno-lto',
        'EXTRA_LDFLAGS=-O2 -fno-lto', '../bin/3proxy', cwd=root)
    binary = (root / 'bin/3proxy').read_bytes()
    need(binary.startswith(b'\x7fELF'), '源码构建未生成有效的 Linux 程序。')
    return binary

def get_binary(host):
    with tempfile.TemporaryDirectory(prefix='s5-download-') as folder:
        print(f'正在下载 3proxy {VERSION} ({host.arch}) 并核对 SHA-256 …', flush=True)
        if host.build_local:
            return build_binary(Path(folder))
        cpu, expected, binary_hash = RELEASE[host.arch]
        pkg = Path(folder) / 'package.deb'
        tree = Path(folder) / 'extracted'
        download(f'3proxy-{VERSION}.{cpu}.deb', expected, pkg)
        run('dpkg-deb', '-x', pkg, tree)
        binary = (tree / 'bin/3proxy').read_bytes()
        need(hashlib.sha256(binary).hexdigest() == binary_hash, '3proxy 程序校验未通过。')
        return binary

def firewall():
    if not shutil.which('ufw'):
        return False
    status = out('ufw', 'status')
    need(status.startswith(('Status: active', 'Status: inactive')), '无法确认 UFW 状态。')
    return status.startswith('Status: active')

def marker(c):
    return f's5-ubuntu-{c.tag}-{c.port}'

def rule(c):
    return ['allow', 'proto', 'tcp', 'from', '0.0.0.0/0', 'to', c.ip,
            'port', str(c.port), 'comment', marker(c)]

def tagged(c):
    if not shutil.which('ufw'):
        return False
    return marker(c) in out('ufw', 'show', 'added') or marker(c) in out('ufw', 'status')

def unrule(c):
    if tagged(c):
        run('ufw', '--force', 'delete', *rule(c))
        need(not tagged(c), '旧防火墙规则仍存在，请检查 sudo ufw status numbered。')

def free_port(old=None, requested=None):
    rules = out('ufw', 'show', 'added') if shutil.which('ufw') else ''
    for _ in range(150):
        port = requested if requested is not None else 20000 + secrets.randbelow(40001)
        need(20000 <= port <= 60000, '端口范围为 20000～60000。')
        if port == old or re.search(rf'(?<![0-9]){port}(?![0-9])', rules):
            if requested is not None:
                break
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as test:
                test.bind(('0.0.0.0', port))
                return port
        except OSError:
            if requested is not None:
                break
    raise RuntimeError('端口已占用、已有相关 UFW 规则或无法分配，请重试。')

def greeting(c, method, expected):
    with socket.create_connection((c.ip, c.port), timeout=2) as client:
        client.sendall(bytes((5, 1, method)))
        result = client.makefile('rb').read(2)
        need(result == bytes((5, expected)), 'SOCKS5 认证方式检查未通过。')

def ready(c):
    last = ''
    for _ in range(20):
        try:
            greeting(c, 0, 255)
            greeting(c, 2, 2)
            need(out('systemctl', 'is-active', SERVICE) == 'active', '服务未就绪。')
            return
        except (OSError, RuntimeError) as e:
            last = str(e)
            time.sleep(0.25)
    raise RuntimeError('未确认服务和账号认证，请用 s5 logs 检查日志。' + last)

def probe(c):
    # Credentials go to curl through stdin, never a process argument or environment variable.
    params = f'proxy = "socks5h://{c.ip}:{c.port}"\nproxy-user = "{c.user}:{c.password}"\n'
    try:
        p = sp.run(['curl', '-q', '--config', '-', '--noproxy', '', '-fsS', '--max-time', '12',
                    '--connect-timeout', '6', '--max-filesize', '128', 'https://api.ipify.org'],
                   input=params, encoding='utf-8', stdout=sp.PIPE, stderr=sp.PIPE, timeout=15)
        if p.returncode == 0 and p.stdout.strip() == c.ip:
            print('通过代理验证成功，HTTPS 出口为本机公网 IPv4。')
            return True
        print(f'未确认实际出口 (curl {p.returncode})。请检查 DNS、网络和服务日志，稍后执行 s5 check。')
    except (OSError, sp.TimeoutExpired) as exc:
        print('出口检测暂不可用。', exc)
    return False

def best_effort(label, func, *args):
    try:
        func(*args)
    except Exception as exc:
        print(f'请手动检查{label}，{exc}', file=sys.stderr)

def activate(c, old=None):
    same_port = old and old.port == c.port
    allow = firewall() and not same_port
    try:
        atomic(CONF, render(c), 0o600)
        run('systemctl', 'restart', SERVICE)
        ready(c)
        if allow:
            run('ufw', *rule(c))
            need(tagged(c), '无法核对 UFW 规则标记。')
        if not old:
            run('systemctl', 'enable', SERVICE)
    except BaseException:
        if allow:
            best_effort('新端口的 UFW 规则', unrule, c)
        if old:
            print('配置未生效，恢复之前的配置。', file=sys.stderr)
            atomic(CONF, render(old), 0o600)
            run('systemctl', 'restart', SERVICE)
            ready(old)
        raise
    if old and not same_port:
        try:
            unrule(old)
        except Exception as exc:
            print(f'新服务已运行。未能确认旧规则清除，{exc}', file=sys.stderr)
            print('请核对规则标记后清理旧端口。\nsudo ufw delete ' + ' '.join(rule(old)), file=sys.stderr)
        print(f'如使用云防火墙，请放行 TCP {c.port} 并移除已不用的 TCP {old.port} 规则。')

def show(c):
    print(f"""
SOCKS5   ·   IPv4   ·   TCP
主机      {c.ip}
端口      {c.port}
代理账号  {c.user}
代理密码  {c.password}

指定格式
socks5://{c.ip}:{c.port}:{c.user}:{c.password}

四段式
{c.ip}:{c.port}:{c.user}:{c.password}

标准 URI
socks5://{c.user}:{c.password}@{c.ip}:{c.port}
""")
    print(f'若有云防火墙，请放行 TCP {c.port}。管理菜单用 sudo s5。')
    print('请保护以上信息。SOCKS5 账号密码会明文传输，请勿复用其他密码。')

def remove_files():
    for path in FILES:
        unlink(path)
    for folder in (ETC, BIN.parent):
        try:
            folder.rmdir()
        except OSError:
            pass
    run('systemctl', 'daemon-reload')

def install(source):
    if CONF.is_file():
        c = load()
        need(all(p.is_file() for p in FILES), '安装不完整，请先检查现有文件。')
        print('已经安装，保留现有账号、密码和端口。')
        show(c)
        return
    host = check_host()
    for p in (*FILES, ETC, BIN.parent):
        need(not os.path.lexists(p), f'已有文件或目录 {p}，请确认用途，未覆盖。')
    need(not shutil.which('s5'), '已有名为 s5 的命令，未覆盖。')
    need(not run('systemctl', 'show', '--property=FragmentPath', '--value', SERVICE,
                 quiet=True, check=False).stdout.strip(),
         '已存在同名服务，未覆盖。')
    dependencies(host)
    c = Config(address(), free_port(), username(), password(), secrets.token_hex(6))
    binary = get_binary(host)
    manager = source.read_bytes()
    need(b'# s5-ubuntu /' in manager, '请从下载到本地的 install.sh 执行安装。')
    try:
        ETC.mkdir(mode=0o700)
        for p in (BIN.parent.parent, BIN.parent, MANAGER.parent):
            if not p.exists():
                p.mkdir(mode=0o755)
                p.chmod(0o755)
        atomic(BIN, binary, 0o755)
        atomic(MANAGER, manager, 0o700)
        atomic(UNIT, service_text(host.systemd), 0o644)
        run('systemctl', 'daemon-reload')
        activate(c)
    except BaseException:
        if UNIT.is_file():
            run('journalctl', '-u', SERVICE, '-n', '12', '--no-pager', check=False)
            best_effort('服务', run, 'systemctl', 'disable', '--now', SERVICE)
        remove_files()
        raise
    print('已安装，开机自启已启用。本机确认服务监听，拒绝匿名连接。')
    print('此端口接受任意来源 IPv4 的账号密码认证。云防火墙由你在服务商控制台管理。')
    show(c)
    probe(c)

def ask(prompt):
    print(prompt, end='', flush=True)
    with open('/dev/tty', 'r', encoding='utf-8') as tty:
        return tty.readline().strip()

def change(c, cmd, arg):
    if cmd == 'user':
        new = c._replace(user=arg or username())
    elif cmd == 'password':
        new = c._replace(password=password())
    else:
        new = c._replace(port=free_port(c.port, int(arg) if arg else None))
    validate(new)
    activate(new, c)
    print('变更成功，旧连接信息已失效。请同步更新客户端。')
    show(new)

def uninstall(c):
    if ask('输入 DELETE 确认卸载，删除本机专用配置和账号，其他输入取消。 ') != 'DELETE':
        print('已取消。')
        return False
    unrule(c)
    run('systemctl', 'disable', '--now', SERVICE)
    remove_files()
    print(f'已卸载。若云防火墙有 TCP {c.port} 规则，请在云平台删除。')
    return True

def action(cmd, arg):
    c = load()
    if cmd == 'show':
        show(c)
    elif cmd in ('user', 'password', 'port'):
        change(c, cmd, arg)
    elif cmd == 'status':
        run('systemctl', 'status', SERVICE, '--no-pager', '--lines=0', check=False)
        print(f'IPv4 监听地址 {c.ip}:{c.port}')
        print('UFW 已启用。' if firewall() else 'UFW 未启用或未安装。')
        if tagged(c):
            print('已识别本脚本创建的 UFW 规则。')
    elif cmd == 'restart':
        run('systemctl', 'restart', SERVICE)
        ready(c)
        print('服务已重启，认证方式检查通过。')
    elif cmd == 'logs':
        run('journalctl', '-u', SERVICE, '-n', '50', '--no-pager')
    elif cmd == 'check':
        ready(c)
        print('本机监听正常，拒绝匿名连接，要求账号密码。')
        need(probe(c), '仅完成本机认证方式检查，未确认公网出口。')
    elif cmd == 'uninstall':
        return uninstall(c)
    else:
        raise RuntimeError('请运行 sudo s5 打开菜单。')
    return False

def menu():
    opts = ['show', 'user', 'password', 'port', 'status', 'restart', 'logs', 'check', 'uninstall']
    while True:
        print("""
    s5   ·   3proxy / IPv4 / TCP
 1  查看代理信息           2  更换用户名
 3  生成新密码             4  更换端口
 5  查看运行状态           6  重启服务
 7  查看服务日志           8  测试代理和出口
 9  卸载                   0  退出
""", flush=True)
        n = ask('请选择 0～9  ')
        if n in ('0', ''):
            return
        if n not in tuple('123456789'):
            continue
        cmd = opts[int(n)-1]
        arg = ''
        if cmd == 'user':
            arg = ask('10 位字母数字，以字母开头，回车随机生成  ')
        if cmd == 'port':
            arg = ask('端口 20000～60000，回车随机生成  ')
        if cmd in ('user', 'password', 'port') and ask('现有连接会中断，确认变更？[y/N] ').lower() != 'y':
            continue
        if action(cmd, arg):
            return

def main():
    source = Path(sys.argv[1]).resolve()
    args = sys.argv[2:]
    cmd = args[0] if args else ('menu' if source == MANAGER else 'install')
    need(len(args) <= (2 if cmd in ('port', 'user') else 1), '请用 sudo s5 查看可选操作。')
    with open('/run/s5-ubuntu.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('另一个 s5 操作正在运行，请先退出其他菜单。') from None
        if cmd == 'install':
            install(source)
        elif cmd == 'menu':
            menu()
        else:
            action(cmd, args[1] if len(args) > 1 else '')

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit('操作已中止。')
    except (OSError, ValueError, RuntimeError) as e:
        sys.exit(f'操作未完成。{e}')
S5_PY
