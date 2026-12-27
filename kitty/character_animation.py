"""Visual-only animation scheduler; physics and behavior remain independent."""
import random

class CharacterAnimator:
    def __init__(self, rng=None):
        self.rng=rng or random.Random()
        self.previous=None
        self.entered=0.
        self.blink_due=0.
        self.groom_due=0.
        self.action=None
        self.action_start=0.

    def choose(self, base, available, now):
        quiet=base in ("idle","sit")
        was_quiet=self.previous in ("idle","sit")
        if base!=self.previous and not (quiet and was_quiet):
            prior=self.previous
            self.entered=now
            self.action=None
            self.blink_due=now+self.rng.uniform(3.0,6.0)
            self.groom_due=now+self.rng.uniform(7.0,14.0)
            if quiet and prior=="sleep" and "stretch_00" in available:
                self.action="stretch";self.action_start=now
        self.previous=base
        if base=="sleep" and "sleep_00" in available:
            return f"sleep_{int((now-self.entered)*1.5)%4:02d}"
        if not quiet:
            return base
        if self.action:
            t=now-self.action_start
            frames=6 if self.action=="groom" else 5
            duration=2.4 if self.action=="groom" else 1.7
            if t<duration:
                i=(int(t*5)%frames if self.action=="groom"
                   else min(frames-1,int(t*frames/duration)))
                return f"{self.action}_{i:02d}"
            self.action=None
            self.blink_due=now+3.
        if now>=self.groom_due and "groom_00" in available:
            self.action="groom";self.action_start=now
            self.groom_due=now+self.rng.uniform(20.,40.)
            return "groom_00"
        if now>=self.blink_due and base+"_blink" in available:
            if now-self.blink_due<.18:
                return base+"_blink"
            self.blink_due=now+self.rng.uniform(3.,7.)
        return base
