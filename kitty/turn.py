"""Time-based sprite direction transition; no image or platform changes."""
import math

class TurnAnimator:
    def __init__(self,right=True,seconds=.28,dwell=.075):
        self.target=1. if right else -1.
        self.value=self.target
        self.start=self.target
        self.started=None
        self.duration=seconds
        self.seconds=seconds
        self.dwell=dwell
        self.pending=self.target
        self.pending_since=None

    def _advance(self,now):
        if self.started is None:return
        t=max(0.,min(1.,(now-self.started)/self.duration))
        eased=.5-.5*math.cos(math.pi*t)
        self.value=self.start+(self.target-self.start)*eased
        if t>=1.:
            self.value=self.target
            self.started=None

    def update(self,right,now):
        self._advance(now)
        requested=1. if right else -1.
        if requested!=self.pending:
            self.pending=requested
            self.pending_since=now
        if requested!=self.target and (self.pending_since is None or now-self.pending_since>=self.dwell):
            self.start=self.value
            self.target=requested
            self.started=now
            self.duration=max(.12,self.seconds*abs(self.target-self.start)/2.)
        # Keep a small visible edge at the midpoint. Values remain continuous
        # internally, even when the requested direction changes mid-turn.
        sign=1. if self.value>0 else -1. if self.value<0 else self.target
        return sign*max(.065,abs(self.value))
