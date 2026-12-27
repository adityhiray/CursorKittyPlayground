"""Time-based visual-only pose interpolation. Existing physics is untouched."""
import math
class MotionState:
    def __init__(self):
        self.level=None
        self.last_time=None
        self.initialized_at=None
    def select(self,name,frame,right,now,available):
        target=2. if name.startswith('sleep') else 1. if name.startswith(('sit','groom')) else 0.
        airborne=name=='jump'
        if self.level is None or airborne:
            self.level=target
            self.initialized_at=now
        dt=max(0.,min(.12,now-self.last_time)) if self.last_time is not None else 0.
        self.last_time=now
        if not airborne:
            rate=2.8 if target<self.level else 1.9
            delta=target-self.level
            self.level+=max(-dt*rate,min(dt*rate,delta))
        prefix='' if right else 'left_'
        # Turn frames remain actual orbital images; do not fight direction animation.
        if frame.startswith('turn_'):
            return frame
        if abs(self.level-target)>1e-5:
            if self.level<=1:
                f=max(1,min(7,round(self.level*8)));candidate=prefix+f'pose_sit_{f:02d}'
            else:
                f=max(1,min(7,round((self.level-1)*8)));candidate=prefix+f'pose_sleep_{f:02d}'
            if candidate in available:return candidate
        if name in ('idle','sit'):
            # Slow independent tail sway; blinking/grooming supplied by existing animator.
            index=int((now-self.initialized_at)*3)%6
            candidate=prefix+f'tail_{name}_{index:02d}'
            if candidate in available:return candidate
        return frame

def angry_frame(frame):
    left=frame.startswith('left_')
    prefix='left_' if left else ''
    base=frame[5:] if left else frame
    if base.startswith('run_'):return prefix+'walk_'+base[-2:]
    if base.startswith('pose_'):return prefix+'idle'
    if base.startswith('tail_idle_'):return prefix+'idle'
    if base.startswith('tail_sit_'):return prefix+'sit'
    return frame
