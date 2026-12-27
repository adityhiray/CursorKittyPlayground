"""Local cursor-only, time-based visual anger. No I/O or saved personal data."""
class Temperament:
    def __init__(self):
        self.mix=0.;self.remaining=0.;self.cooldown=0.
        self.previous=None;self.direction=0;self.reversals=0;self.window=0.
        self.automatic=True
    def clear_gesture(self):
        self.previous=None;self.direction=0;self.reversals=0;self.window=0.
    def trigger(self):
        self.remaining=8.;self.cooldown=18.;self.clear_gesture()
    def soothe(self):
        self.remaining=0.;self.clear_gesture()
    def update(self,dt,mouse,pet,size,enabled=True):
        dt=max(0.,min(float(dt),.1));self.remaining=max(0.,self.remaining-dt);self.cooldown=max(0.,self.cooldown-dt)
        sleeping=pet.state=='sleep'
        if sleeping:self.soothe()
        eligible=(self.automatic and enabled and pet.grounded and pet.state in ('idle','sit') and self.cooldown<=0 and not sleeping)
        near=abs(mouse[0]-pet.x)<size*.65 and abs(mouse[1]-(pet.y-size*.38))<size*.55
        if not eligible or not near:self.clear_gesture()
        else:
            self.window+=dt
            if self.window>2.0:self.clear_gesture()
            if self.previous is not None and dt>0:
                dx=mouse[0]-self.previous[0]
                speed=abs(dx)/dt
                if speed>=max(450.,size*3.2) and abs(dx)>=3:
                    direction=1 if dx>0 else -1
                    if self.direction and self.direction!=direction:self.reversals+=1
                    self.direction=direction
                    if self.reversals>=3:self.trigger()
            self.previous=mouse
        target=1. if self.remaining>0 else 0.
        step=dt/(.28 if target else .48)
        self.mix=max(0.,min(1.,self.mix+max(-step,min(step,target-self.mix))))
        return self.mix
