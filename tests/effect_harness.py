"""TEST ONLY. Fake effect execution for the offline suites. Production classes take no gate argument; they ask
integration.activation.new_gate(), which always denies. This harness rebinds that name for the duration of a `with` block (the
gates are created at construction), so the doubles can run. A static test keeps this module out of everything but tests/."""
import contextlib
from unittest import mock

from integration import activation


class TestEffectGate:
    """Executes the effect. With latching (default) an exception latches it for good and later calls raise EffectLatched."""
    __test__ = False

    def __init__(self, permit=lambda kind: None, on_latch=None, latching=True):
        self._permit, self._on_latch, self._latching, self.latched = permit, on_latch, latching, None

    def call(self, kind, fn, *args, **kwargs):
        if self.latched:
            raise activation.EffectLatched(self.latched)
        code = self._permit(kind)
        if code is not None:
            raise activation.EffectDenied(code)
        try:
            return fn(*args, **kwargs)
        except BaseException:
            if self._latching:
                self.latched = "EFFECT_OUTCOME_UNKNOWN"
                hook, self._on_latch = self._on_latch, None
                if hook is not None:
                    try:
                        hook(self.latched)
                    except Exception:  # noqa: BLE001
                        pass
            raise

    wrap = activation.EffectGate.wrap
    wrap_callable = activation.EffectGate.wrap_callable


@contextlib.contextmanager
def permitting(gate=None):
    """Production classes constructed inside this block get `gate` (default: a non-latching permissive one)."""
    g = gate or TestEffectGate(latching=False)
    with mock.patch.object(activation, "new_gate", lambda: g):
        yield g
