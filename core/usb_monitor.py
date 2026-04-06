import os

import win32file
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


def get_removable_drives():
    drives = []
    bitmask = win32file.GetLogicalDrives()

    for index in range(26):
        if not (bitmask & (1 << index)):
            continue

        drive = f"{chr(65 + index)}:\\"
        try:
            if win32file.GetDriveType(drive) == win32file.DRIVE_REMOVABLE:
                drives.append(drive)
        except Exception:
            continue

    return drives


class RemovableDriveEventHandler(FileSystemEventHandler):
    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def on_created(self, event):
        if not event.is_directory:
            self.callback(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.callback(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.callback(event.dest_path)


class USBDriveMonitor:
    def __init__(self, on_file_detected):
        self.on_file_detected = on_file_detected
        self.observers = {}

    def sync(self):
        current_drives = set(get_removable_drives())
        known_drives = set(self.observers.keys())

        added_drives = current_drives - known_drives
        removed_drives = known_drives - current_drives

        for drive in removed_drives:
            observer = self.observers.pop(drive, None)
            if observer:
                observer.stop()
                observer.join(timeout=2)

        for drive in added_drives:
            handler = RemovableDriveEventHandler(self.on_file_detected)
            observer = Observer()
            observer.schedule(handler, drive, recursive=True)
            observer.start()
            self.observers[drive] = observer

        return sorted(added_drives), sorted(removed_drives)

    def stop(self):
        for drive, observer in list(self.observers.items()):
            observer.stop()
            observer.join(timeout=2)
            self.observers.pop(drive, None)
