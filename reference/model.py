"""Pure length-only Linux execve accounting reference (EXP-006, not release)."""
from dataclasses import dataclass

MAX_COUNT = (1 << 31) - 1
MAX_U64 = (1 << 64) - 1
FLOOR = 131072
CAP = 6 * 1024**2
SINGLE = 32 * 4096
PTR = 8


def integer(x, lo=0, hi=MAX_U64):
    if type(x) is not int or not lo <= x <= hi:
        raise ValueError('invalid integer')
    return x


def summarize(groups):
    """(payload byte length excluding NUL, multiplicity), no raw data."""
    count = size = maximum = oversized = 0
    for length, repeat in groups:
        integer(length); integer(repeat, 1, MAX_COUNT)
        count += repeat
        size += (length + 1) * repeat
        maximum = max(maximum, length + 1)
        oversized += repeat if length + 1 > SINGLE else 0
    return count, size, maximum, oversized


@dataclass(frozen=True)
class Rewrite:
    interpreter_bytes: int
    option_bytes: int | None = None


def predict(*, stack_bytes, path_bytes, argv0_bytes, tail=(), env=(), chain=()):
    """Explicit native x86-64/4KiB modern Linux profile; resolved chain only.

    chain=None means unknown format/chain. No filesystem inspection, execution,
    or environment access. Budget verdict is conditional, not errno prediction.
    """
    if stack_bytes is not None:
        integer(stack_bytes)
    integer(path_bytes, 1, 4095)
    if argv0_bytes is not None:
        integer(argv0_bytes)
    ac, a, amax, ao = summarize(tail)
    ec, e, emax, eo = summarize(env)
    if argv0_bytes is None and ac:
        raise ValueError('tail requires argv0')
    argc = ac + (argv0_bytes is not None)
    first = (0 if argv0_bytes is None else argv0_bytes) + 1
    a += first
    limit = CAP if stack_bytes is None else max(FLOOR, min(CAP, stack_bytes // 4))
    pointers = (max(argc, 1) + ec) * PTR
    base = path_bytes + 1 + a + e + pointers
    causes = []
    if argc > MAX_COUNT or ec > MAX_COUNT:
        causes.append('vector_count')
    if ao or first > SINGLE:
        causes.append('argument_string')
    if eo:
        causes.append('environment_string')
    if base > limit:
        causes.append('initial_aggregate')
    stages = [base]
    current = path_bytes + 1
    if chain is not None:
        chain = tuple(chain)
        if len(chain) > 4:
            raise ValueError('unsupported chain depth')
        for step in chain:
            if not isinstance(step, Rewrite):
                raise ValueError('invalid rewrite')
            interp = integer(step.interpreter_bytes, 1, 253) + 1
            option = 0 if step.option_bytes is None else integer(step.option_bytes, 1, 252) + 1
            # The supplied chain must describe already parsed valid shebangs.
            if interp + option > 255:
                raise ValueError('unsupported shebang lengths')
            stages.append(stages[-1] - first + current + interp + option)
            current = first = interp
        if max(stages[1:], default=0) > limit:
            causes.append('rewrite_aggregate')
    verdict = 'over_budget' if causes else 'unknown' if chain is None else 'within_budget'
    return dict(verdict=verdict, causes=causes, budget_bytes=limit,
                argv_bytes=a, env_bytes=e, path_bytes=path_bytes+1,
                pointer_bytes=pointers, argc=argc, envc=ec,
                stages_bytes=stages, peak_bytes=max(stages),
                headroom_bytes=limit-max(stages), synthetic_argv0=argc==0)
