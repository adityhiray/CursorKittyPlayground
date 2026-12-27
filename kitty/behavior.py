"""Time-based desktop pet personality and action selection."""
import math
import random

# Curiosity, playfulness, sociability, stamina. Tunable design defaults, not breed traits.
PERSONALITIES = {
    "classic": (78, 65, 80, 1.00),
    "ginger": (75, 90, 75, 1.15),
    "silver": (60, 38, 45, .90),
    "midnight": (90, 78, 55, 1.10),
    "shadow": (82, 70, 32, 1.00),
    "snow": (48, 30, 65, .85),
}

class KittyBrain:
    def __init__(self, character="classic", rng=None):
        self.rng = rng if rng is not None else random.Random()
        self.energy = 80.
        self.character = None
        self.bonds = {name: 0. for name in PERSONALITIES}
        self.happiness = {name: 65. for name in PERSONALITIES}
        self.set_character(character)

    def set_character(self, character):
        self.character = character if character in PERSONALITIES else "classic"
        self.curiosity, self.playfulness, self.affection, self.stamina = PERSONALITIES[self.character]
        self.reset_context()

    @property
    def bond(self):
        return self.bonds[self.character]

    @property
    def mood(self):
        return self.happiness[self.character]

    def pet(self):
        if self.action in ("rest","petting"):
            return False
        self.bonds[self.character] = min(100., self.bond + 3.)
        self.happiness[self.character] = min(100., self.mood + 7.)
        self._enter("petting")
        return True

    def reset_context(self):
        self.action = "wander"
        self.remaining = 5.
        self.elapsed = 0.
        self.previous_mouse = None
        self.mouse_speed = 0.
        self.inactivity = 0.
        self.hunt_cooldown = 10.
        self.zoom_cooldown = 24.
        self.groom_cooldown = 15.

    def _enter(self, action):
        durations = {
            "wander": (7, 15), "explore": (7, 13),
            "observe": (4, 10), "stalk": (2, 4),
            "pounce": (1.0, 1.4), "zoomies": (2.5, 5),
            "groom": (3, 5), "rest": (18, 38), "stretch": (1.7, 1.7), "petting": (3.0, 3.8),
        }
        self.action = action
        self.elapsed = 0.
        self.remaining = self.rng.uniform(*durations[action])
        if action == "pounce": self.hunt_cooldown = self.rng.uniform(18, 35)
        if action == "zoomies": self.zoom_cooldown = self.rng.uniform(35, 65)
        if action == "groom": self.groom_cooldown = self.rng.uniform(25, 50)
        return action

    def update(self, dt, mouse, pet):
        dt = max(0., min(dt, .1))
        if self.previous_mouse is not None and dt:
            speed = math.dist(mouse, self.previous_mouse) / dt
            alpha = 1 - math.exp(-dt / .18)
            self.mouse_speed += alpha * (speed - self.mouse_speed)
        self.previous_mouse = mouse
        self.inactivity = self.inactivity + dt if self.mouse_speed < 10 else 0.
        for key in ("hunt_cooldown", "zoom_cooldown", "groom_cooldown"):
            setattr(self, key, max(0., getattr(self, key)-dt))
        rates = {"wander": -.4, "explore": -.7, "observe": .25, "stalk": -.8,
                 "pounce": -3., "zoomies": -3., "groom": .4, "rest": 2.3, "stretch": .15, "petting": .4}
        rate = rates[self.action]
        self.energy = max(0., min(100., self.energy + dt * (rate/self.stamina if rate < 0 else rate)))
        # Happiness gently returns toward a baseline rather than punishing inactivity.
        self.happiness[self.character] = self.mood + (65.-self.mood)*min(1.,dt/480.)
        self.elapsed += dt
        self.remaining -= dt
        if not pet.grounded:
            return self.action  # Finish a jump before changing plans.
        dx, dy = mouse[0]-pet.x, mouse[1]-pet.y
        near = math.hypot(dx, dy) < 225 and abs(dy) < 125
        hunt = near and 35 < self.mouse_speed < 1800 and self.hunt_cooldown <= 0
        if self.action == "rest":
            if self.remaining <= 0 and self.energy >= 65:
                return self._enter("stretch")
            return self.action
        if self.energy < 24 and self.action not in ("pounce", "stretch", "petting"):
            return self._enter("rest")
        if self.remaining > 0:
            return self.action
        if self.action == "stalk":
            if near and 24 <= abs(dx) <= 135 and self.energy > 45 and self.hunt_cooldown <= 0:
                return self._enter("pounce")
            self.hunt_cooldown = max(self.hunt_cooldown, 8.)
            return self._enter("observe")
        if self.action in ("pounce", "zoomies", "petting"):
            return self._enter("observe")
        if self.action == "stretch":
            return self._enter("wander")
        weights = {
            "wander": 32, "explore": self.curiosity*.34,
            "observe": 18+self.affection*.17+self.bond*.12, "rest": 5+(100-self.energy)*.20,
            "groom": 11 if self.groom_cooldown <= 0 else 0,
            "stalk": self.playfulness*.50 if hunt and self.energy > 45 else 0,
            "zoomies": self.playfulness*.14 if self.zoom_cooldown <= 0 and self.energy > 72 else 0,
        }
        if self.inactivity > 12:
            weights["rest"] *= 1.8
            weights["observe"] *= .65
        if self.action in weights:
            weights[self.action] *= .20
        return self._enter(self.rng.choices(list(weights), weights=list(weights.values()), k=1)[0])
