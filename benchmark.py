#!/usr/bin/env python3
"""Synthetic engine-only throughput benchmark; no production data or keys."""
import argparse
import tempfile
import time
from pathlib import Path
from engine import Engine


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mib',type=int,default=25)
    p.add_argument('--verify',action='store_true')
    p.add_argument('--redaction-report',action='store_true')
    p.add_argument('--profile',action='store_true')
    a=p.parse_args()
    if a.mib<1: p.error('--mib must be positive')
    line='2026-12-11 INFO host=server123.internal.example.com src=10.0.0.1 user=demo password=synthetic-secret status=200 action=allowed\n'
    spec=dict(key='ab'*32,domains=['internal.example.com'],terms=['server123'],rules=['secrets','sessionCookies','ips','hosts','users','paths'],custom=[],profile=a.profile)
    with tempfile.TemporaryDirectory() as td:
        src=Path(td)/'synthetic.log'; dest=Path(td)/'out.log'
        size=a.mib*1048576
        with src.open('w',encoding='utf-8',newline='') as f:
            for _ in range(size//len(line)): f.write(line)
            if size%len(line): f.write('x'*(size%len(line)))
        engine=Engine(spec)
        start=time.perf_counter()
        with src.open('r',encoding='utf-8',newline='') as source, dest.open('w',encoding='utf-8',newline='') as output:
            info,rows=engine.stream(source,output,a.redaction_report,a.verify)
        elapsed=time.perf_counter()-start
        print('Input: %.2f MiB | elapsed: %.3f s | throughput: %.3f MiB/s' %(size/1048576,elapsed,size/1048576/elapsed))
        print('Replacements:',sum(info['counts'].values()),'Residual matches:',sum(r['after'] for r in rows) if a.verify else 'not checked')
        for name,seconds in sorted(info['profile_seconds'].items(),key=lambda x:-x[1]): print('%-35s %.3f s'%(name,seconds))
        print('Engine-only synthetic test; excludes archive compression, extraction, scheduling and real inventory complexity.')

if __name__=='__main__': main()
