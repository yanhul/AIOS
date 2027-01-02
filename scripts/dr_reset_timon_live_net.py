"""Bounded IPv4 network lease for disposable hosted-CI qualification only.

There is no default route, no resolver in the child, and only pinned public
IPv4 destination addresses on TCP 443. Shared CDN addresses do not prove
host isolation; the pinned HTTPS route and public-only workload are separate.
Never use this on a shared host. No provider request is made by this helper.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import uuid

HOSTS = ('raw.githubusercontent.com', 'opencode.ai', 'models.dev')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}


def ci_only():
    if (os.geteuid() != 0 or os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
            or not re.fullmatch(r'[0-9]+', os.environ.get('GITHUB_RUN_ID', ''))
            or Path('/proc/1/comm').read_text().strip() != 'systemd'):
        raise RuntimeError('dedicated GitHub-hosted Linux runner required')


def check_addresses(values):
    out = {}
    if set(values) != set(HOSTS):
        raise ValueError('unexpected pinned DNS host')
    for host in HOSTS:
        ips = sorted(set(values[host]))
        if not 0 < len(ips) <= 8:
            raise ValueError('address bound exceeded')
        for value in ips:
            addr = ipaddress.IPv4Address(value)
            if not addr.is_global or addr.is_multicast or addr.is_reserved:
                raise ValueError('non-global destination')
        out[host] = ips
    return out


def resolve_hosts():
    return check_addresses({host: [r[4][0] for r in socket.getaddrinfo(
        host, 443, socket.AF_INET, socket.SOCK_STREAM)] for host in HOSTS})


def pinned_hosts_text(values):
    entries = check_addresses(values)
    return '127.0.0.1 localhost\n::1 localhost\n' + ''.join(
        f'{addr} {host}\n' for host in HOSTS for addr in entries[host])


def command(args):
    return subprocess.run(list(map(str, args)), env=ENV, timeout=15,
                          check=True, capture_output=True, text=True).stdout


class EgressLease:
    def __init__(self, manager_pid, addresses):
        ci_only()
        self.pid = int(manager_pid)
        self.net = Path(f'/proc/{self.pid}/ns/net')
        if self.pid <= 1 or os.readlink(self.net) == os.readlink('/proc/self/ns/net'):
            raise RuntimeError('private manager net namespace required')
        self.enter = ['/usr/bin/nsenter', '--net='+str(self.net), '--']
        self.addresses = sorted({a for v in check_addresses(addresses).values() for a in v})
        suffix = uuid.uuid4().hex[:8]
        self.outer = 'a52h'+suffix
        self.inner = 'a52n'+suffix
        self.host = '198.18.252.1'
        self.child = '198.18.252.2'
        self.undo = []

    def apply(self, args, inverse=None):
        command(args)
        if inverse is not None:
            self.undo.append(inverse)

    def start(self):
        links = json.loads(command([*self.enter, 'ip', '-j', 'link', 'show']))
        if [x['ifname'] for x in links] != ['lo']:
            raise RuntimeError('unexpected preexisting child interface')
        # Host-side changes below are limited to the unique veth, exact source,
        # and exact destination set, on a disposable runner. No blanket NAT.
        network=ipaddress.IPv4Network('198.18.252.0/30')
        for route in json.loads(command(['ip','-j','-4','route','show','table','all'])):
            dst=route.get('dst','default')
            if dst!='default' and ipaddress.IPv4Network(dst,strict=False).overlaps(network):
                raise RuntimeError('qualification subnet collision')
        ip = '/usr/sbin/ip'
        ipt = '/usr/sbin/iptables'
        if not Path(ipt).exists():
            raise RuntimeError('iptables unavailable; refuse egress')
        try:
            self.apply([ip, 'link', 'add', self.outer, 'type', 'veth', 'peer', 'name', self.inner],
                       [ip, 'link', 'del', self.outer])
            self.apply([ip, 'link', 'set', self.inner, 'netns', self.pid])
            self.apply([ip, 'addr', 'add', self.host+'/30', 'dev', self.outer])
            self.apply([ip, 'link', 'set', self.outer, 'up'])
            self.apply([*self.enter, ip, 'addr', 'add', self.child+'/30', 'dev', self.inner])
            self.apply([*self.enter, ip, 'link', 'set', self.inner, 'up'])
            # No IPv6 forwarding or default route. Enforce exact v4 HTTPS
            # destinations inside the child before adding any external route.
            self.apply([*self.enter, ipt, '-P', 'OUTPUT', 'DROP'])
            self.apply([*self.enter, ipt, '-P', 'INPUT', 'DROP'])
            self.apply([*self.enter, ipt, '-A', 'OUTPUT', '-o', 'lo', '-j', 'ACCEPT'])
            self.apply([*self.enter, ipt, '-A', 'INPUT', '-i', 'lo', '-j', 'ACCEPT'])
            self.apply([*self.enter, ipt, '-A', 'INPUT', '-m', 'conntrack', '--ctstate', 'ESTABLISHED', '-j', 'ACCEPT'])
            self.apply([*self.enter, '/usr/sbin/ip6tables', '-P', 'OUTPUT', 'DROP'])
            self.apply([*self.enter, '/usr/sbin/ip6tables', '-P', 'INPUT', 'DROP'])
            self.apply([*self.enter, '/usr/sbin/ip6tables', '-A', 'OUTPUT', '-o', 'lo', '-j', 'ACCEPT'])
            self.apply([*self.enter, '/usr/sbin/ip6tables', '-A', 'INPUT', '-i', 'lo', '-j', 'ACCEPT'])
            # Explicitly drop host-directed traffic from the new veth. Loopback
            # remains local to the namespace and is needed by the actual daemon.
            def rule(table, chain, spec):
                self.apply([ipt, '-t', table, '-I', chain, '1', *spec], [ipt, '-t', table, '-D', chain, *spec])
            rule('filter', 'INPUT', ['-i', self.outer, '-j', 'DROP'])
            rule('filter', 'FORWARD', ['-i', self.outer, '-j', 'DROP'])
            rule('filter', 'FORWARD', ['-o', self.outer, '-j', 'DROP'])
            for addr in self.addresses:
                self.apply([*self.enter, ipt, '-A', 'OUTPUT', '-o', self.inner, '-d', addr+'/32', '-p', 'tcp', '--dport', '443', '-j', 'ACCEPT'])
                rule('filter', 'FORWARD', ['-i', self.outer, '-s', self.child+'/32', '-d', addr+'/32', '-p', 'tcp', '--dport', '443', '-m', 'conntrack', '--ctstate', 'NEW,ESTABLISHED', '-j', 'ACCEPT'])
                rule('filter', 'FORWARD', ['-o', self.outer, '-d', self.child+'/32', '-s', addr+'/32', '-p', 'tcp', '--sport', '443', '-m', 'conntrack', '--ctstate', 'ESTABLISHED', '-j', 'ACCEPT'])
                rule('nat', 'POSTROUTING', ['-s', self.child+'/32', '-d', addr+'/32', '-p', 'tcp', '--dport', '443', '-j', 'MASQUERADE'])
                self.apply([*self.enter, ip, 'route', 'add', addr+'/32', 'via', self.host, 'dev', self.inner])
            old = Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()
            if old not in ('0', '1'):
                raise RuntimeError('unknown host forwarding setting')
            if old != '1':
                self.apply(['/usr/sbin/sysctl', '-w', 'net.ipv4.ip_forward=1'], ['/usr/sbin/sysctl', '-w', 'net.ipv4.ip_forward='+old])
            routes = json.loads(command([*self.enter, ip, '-j', '-4', 'route', 'show']))
            ext = {r.get('dst', '').removesuffix('/32') for r in routes if r.get('gateway') == self.host}
            if ext != set(self.addresses) or any(r.get('dst') == 'default' for r in routes):
                raise RuntimeError('external routes do not match exact address set')
            if any(r.get('dst') == 'default' for r in json.loads(command([*self.enter, ip, '-j', '-6', 'route', 'show']))):
                raise RuntimeError('unexpected IPv6 default route')
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        errors = []
        # Disconnect first, before removing any deny rules. A cleanup error
        # must never briefly open the namespace to arbitrary destinations.
        if self.undo:
            try:
                command(['/usr/sbin/ip', 'link', 'set', self.outer, 'down'])
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(type(exc).__name__)
        while self.undo:
            try:
                command(self.undo.pop())
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(type(exc).__name__)
        if errors:
            raise RuntimeError('qualification network cleanup unverified: '+','.join(errors))
