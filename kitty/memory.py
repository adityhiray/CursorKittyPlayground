"""Small, local-only pet memory. Stores no content, filenames or cursor history."""
import fcntl
import json
import math
import os
from pathlib import Path
import stat
import uuid

CATS=("classic","ginger","silver","midnight","shadow","snow")
MAX_BYTES=4096

def validate(data):
    if not isinstance(data,dict) or set(data)!={"version","cats"} or type(data["version"]) is not int or data["version"]!=1:
        raise ValueError("Unsupported memory format")
    cats=data["cats"]
    if not isinstance(cats,dict) or set(cats)!=set(CATS):
        raise ValueError("Invalid character list")
    for record in cats.values():
        if not isinstance(record,dict) or set(record)!={"bond","happiness"}:
            raise ValueError("Unexpected memory fields")
        for value in record.values():
            if type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=100:
                raise ValueError("Invalid score")
    return data

def private_file(fd):
    s=os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_nlink!=1 or s.st_mode & 0o077:
        raise ValueError("Memory file is not a private regular file")

class MemoryStore:
    def __init__(self, path=None):
        self.path=Path(path) if path is not None else Path.home()/"Library"/"Application Support"/"CursorKittyPlayground"
        self.fd=None
        self.lock=None
        self.enabled=False
        self.open()

    def open(self):
        try:
            # Refuse redirected ancestors rather than follow them into a sync folder.
            for parent in (self.path,*self.path.parents):
                if parent.is_symlink():raise ValueError("Redirected memory path")
            self.path.mkdir(mode=0o700,parents=False,exist_ok=True)
            self.fd=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            s=os.fstat(self.fd)
            if s.st_uid!=os.getuid() or s.st_mode & 0o077:
                raise ValueError("Memory directory is not private")
            self.lock=os.open("memory.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600,dir_fd=self.fd)
            private_file(self.lock)
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.enabled=True
        except (OSError,ValueError):
            self.disable()

    def disable(self):
        self.enabled=False
        for key in ("lock","fd"):
            fd=getattr(self,key)
            if fd is not None:
                os.close(fd)
                setattr(self,key,None)

    def load(self):
        if not self.enabled:return None
        try:
            fd=os.open("memory.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.fd)
        except FileNotFoundError:
            return None
        except OSError:
            self.disable();return None
        try:
            with os.fdopen(fd,"rb") as f:
                private_file(f.fileno())
                raw=f.read(MAX_BYTES+1)
            if len(raw)>MAX_BYTES:raise ValueError("Oversized memory")
            return validate(json.loads(raw))
        except (OSError,ValueError,TypeError,OverflowError):
            self.disable();return None

    def save(self,bonds,happiness):
        if not self.enabled:return False
        temp="tmp-"+uuid.uuid4().hex
        try:
            data=validate({"version":1,"cats":{name:{"bond":round(bonds[name],3),"happiness":round(happiness[name],3)} for name in CATS}})
            raw=(json.dumps(data,sort_keys=True,indent=2)+"\n").encode()
            if len(raw)>MAX_BYTES:raise ValueError("Oversized memory")
            # Refuse surprising target changes, even when replacing atomically.
            try:
                existing=os.open("memory.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.fd)
            except FileNotFoundError:pass
            else:
                try:private_file(existing)
                finally:os.close(existing)
            fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.fd)
            with os.fdopen(fd,"wb") as f:
                f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(temp,"memory.json",src_dir_fd=self.fd,dst_dir_fd=self.fd)
            return True
        except (OSError,ValueError,KeyError,TypeError,OverflowError):
            try:os.unlink(temp,dir_fd=self.fd)
            except OSError:pass
            self.disable()
            return False

    def close(self):
        self.disable()
