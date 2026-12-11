"""Bounded persistent process slots; replace a timed-out worker, not the pool."""
import multiprocessing
import time
from multiprocessing.connection import wait


def worker_loop(conn, spec, directory):
    import traceback
    import pickle
    import os
    from pathlib import Path
    from engine import init_worker, work, sanitized_path
    try:
        init_worker(spec)
        while True:
            task = conn.recv()
            if task is None:
                return
            ident, original, auditing, mappings = task
            started = time.monotonic()
            base = Path(directory) / str(ident)
            try:
                newname = sanitized_path(original)
                with base.with_suffix('.input').open('r',encoding='utf-8',newline='') as source, base.with_suffix('.output').open('w',encoding='utf-8',newline='') as destination:
                    info, rows, elapsed = work(source, destination, original, newname, started, auditing, mappings)
                result = base.with_suffix('.output').stat().st_size
                with base.with_suffix('.result').open('wb') as f:
                    pickle.dump((newname, result, info, rows, elapsed), f, protocol=4)
                conn.send(('ok', ident, time.monotonic()))
            except Exception:
                # Private temporary traceback; do not send raw diagnostic values to console.
                base.with_suffix('.error').write_text(traceback.format_exc(), encoding='utf-8')
                conn.send(('error', ident, time.monotonic()))
    except (EOFError, BrokenPipeError):
        pass
    finally:
        conn.close()


class Slots:
    def __init__(self, workers, spec, directory):
        self.ctx = multiprocessing.get_context('spawn')
        self.spec = spec
        self.directory = directory
        self.slots = []
        self.workers = workers

    def _spawn(self, number):
        parent, child = self.ctx.Pipe()
        p = self.ctx.Process(target=worker_loop, args=(child, self.spec, str(self.directory)))
        try:
            p.start()
        except BaseException:
            parent.close(); child.close(); raise
        child.close()
        return {'number': number, 'process': p, 'conn': parent, 'task': None}

    def __enter__(self):
        try:
            for i in range(self.workers):
                self.slots.append(self._spawn(i+1))
        except BaseException:
            self.__exit__(); raise
        return self

    def _close(self, slot, force=False):
        p = slot['process']
        if p.is_alive():
            if not force:
                try: slot['conn'].send(None)
                except (OSError, EOFError): pass
                p.join(0.2)
            if p.is_alive(): p.terminate(); p.join(0.5)
            if p.is_alive(): p.kill(); p.join()
        p.join(); slot['conn'].close(); p.close()

    def __exit__(self, *exc):
        for slot in self.slots:
            self._close(slot, force=bool(slot['task']))

    def submit(self, ident, member, auditing, mappings):
        slot = next(s for s in self.slots if s['task'] is None)
        slot['task'] = (ident, member, time.monotonic())
        slot['conn'].send((ident, member.name, auditing, mappings))

    def active(self):
        return [(s['number'], *s['task']) for s in self.slots if s['task'] is not None]

    def collect(self, timeout, tick):
        """Return any completed task; timeout includes worker startup and dispatch."""
        import pickle
        while True:
            active = [s for s in self.slots if s['task'] is not None]
            if not active: return None
            ready = wait([s['conn'] for s in active], timeout=0.05)
            for s in active:
                ident, member, started = s['task']
                elapsed = time.monotonic()-started
                base = self.directory / str(ident)
                if s['conn'] in ready:
                    try: state, returned, finished = s['conn'].recv()
                    except EOFError as e: raise RuntimeError('Worker exited unexpectedly') from e
                    if returned != ident: raise RuntimeError('Worker response mismatch')
                    if timeout and finished-started >= timeout:
                        s['task'] = None
                        for suffix in ('.input','.result','.error','.output'):
                            try: base.with_suffix(suffix).unlink()
                            except FileNotFoundError: pass
                        return ident, member, None, finished-started
                    if state == 'error':
                        raise RuntimeError('Worker processing failed; private traceback: '+base.with_suffix('.error').read_text(encoding='utf-8'))
                    if state != 'ok': raise RuntimeError('Invalid worker response')
                    with base.with_suffix('.result').open('rb') as f: result = pickle.load(f)
                    base.with_suffix('.result').unlink(); base.with_suffix('.input').unlink()
                    s['task'] = None
                    return ident, member, result, finished-started
                if not s['process'].is_alive(): raise RuntimeError('Worker exited unexpectedly')
                if timeout and elapsed >= timeout:
                    index = self.slots.index(s)
                    number = s['number']
                    self._close(s, force=True)
                    # Remove closed slot before spawning so cleanup stays safe on failure.
                    self.slots.pop(index)
                    for suffix in ('.input','.result','.error','.output'):
                        try: base.with_suffix(suffix).unlink()
                        except FileNotFoundError: pass
                    self.slots.insert(index, self._spawn(number))
                    return ident, member, None, elapsed
            tick()
