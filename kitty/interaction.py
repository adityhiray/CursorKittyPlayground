"""Pure logic for a deliberate, click-free petting gesture."""
import math

class PettingTracker:
    def __init__(self):
        self.cooldown = 0.
        self.reset_contact()

    def reset_contact(self):
        self.previous = None
        self.anchor = None
        self.direction = 0
        self.reversals = 0
        self.distance = 0.
        self.dwell = 0.

    def reset(self):
        self.cooldown = 0.
        self.reset_contact()

    def update(self, dt, mouse, pet, size, character, enabled=True):
        dt = max(0., min(dt,.1))
        self.cooldown = max(0.,self.cooldown-dt)
        if not enabled or self.cooldown or not pet.grounded or pet.state not in ("sit","idle"):
            self.reset_contact()
            return False
        # The overlay is anchored at the feet; CG screen coordinates count down.
        # Slightly generous head region supports both sprite styles and directions.
        direction = 1 if pet.facing_right else -1
        flat = False  # both active cats are 3D
        sitting = pet.state == "sit"
        cx = pet.x + direction*size*(.15 if sitting else .25)
        cy = pet.y - size*(.49 if sitting else (.34 if flat else .49))
        mx,my = mouse
        if abs(mx-cx) > size*.22 or abs(my-cy) > size*.20:
            self.reset_contact()
            return False
        if self.previous is None:
            self.previous = self.anchor = mouse
            return False
        movement = math.dist(mouse,self.previous)
        self.previous = mouse
        if dt <= 0 or movement/dt > 360:
            self.reset_contact()
            return False
        self.dwell += dt
        self.distance += movement
        dx = mx-self.anchor[0]
        if abs(dx)>=3:
            sign=1 if dx>0 else -1
            if self.direction and sign!=self.direction:
                self.reversals+=1
            self.direction=sign
            self.anchor=mouse
        if self.dwell>=.45 and self.distance>=16 and self.reversals>=1:
            self.cooldown=7.
            self.reset_contact()
            return True
        return False
