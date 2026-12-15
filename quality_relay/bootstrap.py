"""One-shot provisioning for dedicated named volumes; never accepts CLI secrets."""
import os
import stat
import sys
from pathlib import Path


KEYS = {'caller': 'RELAY_BOOTSTRAP_CALLER_KEY',
        'backend': 'RELAY_BOOTSTRAP_RADARR_KEY',
        'tmdb': 'RELAY_BOOTSTRAP_TMDB_KEY'}


def provision(env, *, secrets_dir=Path('/run/secrets'),
              state_dir=Path('/var/lib/quality-relay')):
    values = {name: env.get(key) for name, key in KEYS.items()}
    if any(not isinstance(value, str) or len(value) < 32 or value != value.strip()
           for value in values.values()):
        raise ValueError('Invalid bootstrap credentials')
    if values['caller'] == values['backend']:
        raise ValueError('Bootstrap credentials must be distinct')
    secrets_dir, state_dir = Path(secrets_dir), Path(state_dir)
    # Preflight the complete input set before making any filesystem changes.
    for directory in (secrets_dir, state_dir):
        for parent in (directory, *directory.parents):
            if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
                raise ValueError('Unsafe bootstrap directory')
    existing = set()
    for path in [*(secrets_dir / name for name in values), state_dir / 'journal.db']:
        if path.is_symlink():
            raise ValueError('Unsafe bootstrap target')
        if path.exists():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError('Unsafe bootstrap target')
            if path.parent == secrets_dir:
                if path.read_bytes() != values[path.name].encode('utf-8'):
                    raise ValueError('Existing bootstrap credentials differ')
                existing.add(path.name)
    for directory in (secrets_dir, state_dir):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        os.chown(directory, 10001, 10001)
    for name, value in values.items():
        path = secrets_dir / name
        if name in existing:
            os.chmod(path, 0o600, follow_symlinks=False)
            os.chown(path, 10001, 10001, follow_symlinks=False)
            continue
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            os.fchmod(stream.fileno(), 0o600)
            os.fchown(stream.fileno(), 10001, 10001)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())


def main(argv=None, *, env=None, secrets_dir=Path('/run/secrets'),
         state_dir=Path('/var/lib/quality-relay')):
    try:
        if (sys.argv[1:] if argv is None else argv):
            raise ValueError('Arguments are not accepted')
        provision(os.environ if env is None else env,
                  secrets_dir=secrets_dir, state_dir=state_dir)
    except Exception:
        # Never print exceptions: filesystem errors or future validation may
        # contain caller-supplied values. Only generic status reaches logs.
        print('Bootstrap failed', file=sys.stderr)
        return 1
    print('Bootstrap complete')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
