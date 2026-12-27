"""Frame selection for a real 3-D yaw sequence, without runtime graphics dependencies."""
import math

class TurnSequence:
    def __init__(self,right=True,seconds=.44,dwell=.065):
        self.position=0. if right else 12.
        self.target=self.position
        self.pending=self.target
        self.pending_since=None
        self.start=self.position
        self.started=None
        self.duration=seconds
        self.seconds=seconds
        self.dwell=dwell

    def _advance(self,now):
        if self.started is None:return
        t=max(0.,min(1.,(now-self.started)/self.duration))
        # Mostly linear angular speed with a little acceleration/deceleration.
        eased=.65*t+.35*(.5-.5*math.cos(math.pi*t))
        self.position=self.start+(self.target-self.start)*eased
        if t>=1.:
            self.position=self.target
            self.started=None

    def update(self,right,now,base):
        self._advance(now)
        requested=0. if right else 12.
        # Let the sleeping cat stay asleep in its current direction.
        if base.startswith("sleep"):
            self.position=0. if self.position<=6 else 12.
            self.target=self.pending=self.position
            self.started=self.pending_since=None
            return (base if self.position==0 else "left_"+base,self.position==0)
        if requested!=self.pending:
            self.pending=requested
            self.pending_since=now
        if requested!=self.target and (self.pending_since is None or now-self.pending_since>=self.dwell):
            self.start=self.position
            self.target=requested
            self.started=now
            self.duration=max(.12,self.seconds*abs(self.target-self.start)/12.)
        frame=max(0,min(12,int(self.position+.5)))
        if frame==0:return base,True
        if frame==12:return "left_"+base,False
        mode="jump" if base=="jump" else "sit" if base.startswith(("sit","groom")) else "stand"
        return f"turn_{mode}_{frame:02d}",frame<=6
