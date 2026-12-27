"""Platform geometry and deterministic, screen-coordinate pet physics.
The origin is top-left; positive y is downward. Pet position is its feet.
No macOS dependencies, so this module can be tested independently.
"""
from dataclasses import dataclass
import math
import random

@dataclass(frozen=True)
class Platform:
    id: str
    left: float
    right: float
    y: float

    def contains(self, x, margin=0.0):
        return self.left + margin <= x <= self.right - margin

    def clamp(self, x, margin=0.0):
        if self.right - self.left <= 2 * margin:
            return (self.left + self.right) / 2
        return min(max(x, self.left + margin), self.right - margin)

def subtract_interval(segments, left, right):
    """Remove a horizontally occluded section from candidate edge segments."""
    out = []
    for a,b in segments:
        if right <= a or left >= b:
            out.append((a,b))
        else:
            if a < left: out.append((a,left))
            if right < b: out.append((right,b))
    return out

def make_platforms(rectangles, bounds, min_width=55., headroom=55.):
    """Rectangles in front-to-back order: (id, x, y, width, height)."""
    xmin,ymin,xmax,ymax = bounds
    result = []
    blockers = []
    for ident,x,y,w,h in rectangles:
        left,right = max(x,xmin), min(x+w,xmax)
        if ymin+headroom <= y < ymax and right-left >= min_width:
            segments = [(left,right)]
            for bx,by,bw,bh in blockers:
                if by <= y < by+bh:
                    segments = subtract_interval(segments,bx,bx+bw)
            for i,(a,b) in enumerate(segments):
                if b-a >= min_width:
                    result.append(Platform(f'{ident}:{i}',a,b,y))
        blockers.append((x,y,w,h))
    result.append(Platform("floor",xmin,xmax,ymax))
    return result

@dataclass
class Pet:
    x: float
    y: float
    vx: float = 0.
    vy: float = 0.
    grounded: bool = False
    state: str = "fall"
    facing_right: bool = True
    support: str = ""
    resting: float = 0.
    cooldown: float = 0.
    destination: float | None = None
    target_id: str = ""
    goal_timer: float = 0.
    time: float = 0.

    gravity: float = 1050.
    jump_speed: float = 560.
    foot_margin: float = 15.

    def landing_plan(self, platform, x, speed):
        x = platform.clamp(x,self.foot_margin)
        dy = platform.y-self.y
        discriminant = self.jump_speed**2 + 2*self.gravity*dy
        if discriminant <= 0: return None
        t = (self.jump_speed+math.sqrt(discriminant))/self.gravity
        if t < .18 or t > 1.65: return None
        vx = (x-self.x)/t
        if abs(vx)>speed*1.35: return None
        return vx,t,x

    def step(self,dt,platforms,bounds,mouse,mode="play",speed=190.,rng=None):
        rng = rng or random
        dt = min(max(dt,0.),.04)
        if not dt: return
        self.time += dt
        self.cooldown = max(0., self.cooldown-dt)
        self.goal_timer -= dt
        xmin,ymin,xmax,ymax=bounds
        # A platform only supports the cat while it remains beneath its feet.
        supporting = [p for p in platforms if p.contains(self.x,3) and abs(p.y-self.y)<3.5]
        support = next((p for p in supporting if p.id==self.support),None)
        if self.grounded and support is None:
            support = supporting[0] if supporting else None
        if self.grounded and support is None:
            self.grounded=False; self.support=""; self.vy=0
        if self.grounded and support:
            self.y=support.y
            self.support=support.id
            if mode=="pause":
                self.vx=0; self.resting+=dt
                self.state="sleep" if self.resting>9 else "sit" if self.resting>2 else "idle"
                return
            mx,my=mouse
            # Stalk and pounce on the current surface only. No off-edge leaps.
            if mode in ("stalk", "pounce"):
                offset = 40 if mode == "stalk" else 10
                dest = support.clamp(mx - (offset if mx >= self.x else -offset), self.foot_margin)
                if mode == "stalk" and abs(mx-self.x) <= offset:
                    dest=self.x
                dx = dest-self.x
                if mode == "pounce" and self.cooldown <= 0 and 20 <= abs(dx) <= 125 and abs(my-self.y) < 125:
                    # A shallow same-platform hop: target remains inside the support.
                    launch = 250.
                    flight = 2*launch/self.gravity
                    self.vx=dx/flight;self.vy=-launch
                    self.grounded=False;self.support="";self.state="jump"
                    self.cooldown=5.;self.resting=0.
                    self.facing_right=dx>0
                    return
                self.destination=dest
                self.target_id=support.id
                self.goal_timer=1.
            nearby = math.hypot(mx-self.x,my-self.y)<340
            chase = mode=="chase" or (mode=="play" and nearby)
            if mode not in ("stalk", "pounce") and (chase or self.goal_timer<=0 or self.target_id not in {p.id for p in platforms}):
                if chase:
                    # Prefer surfaces actually below the cursor; never fly directly to it.
                    target=min(platforms,key=lambda p: (
                        abs(p.clamp(mx,self.foot_margin)-mx)+abs(p.y-my)*(.8 if p.y>=my else 1.6)
                        + (0 if p.id==support.id else 18)))
                    self.destination=target.clamp(mx+(-35 if mx>=self.x else 35),self.foot_margin)
                else:
                    # Choose either a walk along this surface or a reachable different surface.
                    candidates=[p for p in platforms if p.id!=support.id
                         and abs(p.y-self.y)<150 and abs(p.clamp(self.x,self.foot_margin)-self.x)<190
                         and self.landing_plan(p,p.clamp(self.x,self.foot_margin),speed) is not None]
                    target=rng.choice(candidates) if candidates and mode!="stroll" and rng.random()<.25 else support
                    self.destination=rng.uniform(target.left+min(self.foot_margin,(target.right-target.left)/2),
                                                 target.right-min(self.foot_margin,(target.right-target.left)/2))
                self.target_id=target.id
                self.goal_timer=rng.uniform(2.4,5.5)
            target=next((p for p in platforms if p.id==self.target_id),support)
            dest=self.destination if self.destination is not None else self.x
            if target.id!=support.id:
                # Aim near the closest reachable point, then walk to a launch position if needed.
                jump_x=target.clamp(dest,self.foot_margin)
                plan=self.landing_plan(target,jump_x,speed)
                if plan is None:
                    jump_x=target.clamp(self.x,self.foot_margin)
                    plan=self.landing_plan(target,jump_x,speed)
                if plan is not None and self.cooldown<=0 and mode!="stroll":
                    self.vx=plan[0];self.vy=-self.jump_speed
                    self.grounded=False;self.support="";self.state="jump";self.cooldown=5.0;self.resting=0
                    if abs(self.vx)>1:self.facing_right=self.vx>0
                    return
                dest=support.clamp(target.clamp(self.x),self.foot_margin)
            else:
                dest=support.clamp(dest,self.foot_margin)
            dx=dest-self.x
            target_vx=max(-speed,min(speed,dx*5))
            accel=850.*dt
            self.vx+=max(-accel,min(accel,target_vx-self.vx))
            if abs(dx)<3 and abs(self.vx)<20:
                self.vx=0;self.resting+=dt
            else:
                self.resting=0
            next_x=self.x+self.vx*dt
            # Deliberately stop at platform edges unless jumping.
            self.x=support.clamp(next_x,3)
            if self.x!=next_x:
                self.vx=0
            if abs(self.vx)>5:self.facing_right=self.vx>0
            self.state=("run" if abs(self.vx)>max(135.,speed*.72) else "walk") if abs(self.vx)>9 else ("sleep" if self.resting>9 else "sit" if self.resting>2 else "idle")
            return
        # Airborne: constant horizontal momentum and gravity. Swept collision, descending only.
        old_x,old_y=self.x,self.y
        self.vy+=self.gravity*dt
        new_x=min(max(old_x+self.vx*dt,xmin+3),xmax-3)
        new_y=old_y+self.vy*dt
        hits=[]
        if self.vy>=0 and new_y>=old_y:
            for p in platforms:
                if old_y-0.01<=p.y<=new_y:
                    f=(p.y-old_y)/max(new_y-old_y,1e-8)
                    cross_x=old_x+(new_x-old_x)*max(0.,min(1.,f))
                    if p.contains(cross_x,3):
                        hits.append((p.y,p,cross_x))
        if hits:
            _,p,cross_x=min(hits,key=lambda hit:hit[0])
            self.x=p.clamp(cross_x,3);self.y=p.y;self.vy=0.;self.vx=0.
            self.grounded=True;self.support=p.id;self.state="idle";self.resting=0
            self.goal_timer=3.0
            self.cooldown=max(self.cooldown,5.0)
            self.target_id=p.id
            self.destination=p.clamp(self.x+40,self.foot_margin)
        else:
            self.x=new_x;self.y=new_y
            self.state="jump" if self.vy<0 else "fall"
        # Failsafe after display geometry changes.
        if self.y>ymax+5:
            self.y=ymax; self.vx=0;self.vy=0;self.grounded=True;self.support="floor"
