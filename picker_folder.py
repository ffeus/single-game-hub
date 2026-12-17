# -*- coding: utf-8 -*-
"""独立进程的文件夹选择器：避免在 HTTP 处理线程里直接操作 tkinter。"""
import os
import sys
import tkinter as tk
from tkinter import filedialog


def main():
    title = sys.argv[1] if len(sys.argv) > 1 else "选择文件夹"
    initial = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else ""

    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
    except Exception:
        pass

    kwargs = {}
    if initial and os.path.isdir(initial):
        kwargs["initialdir"] = initial
    path = filedialog.askdirectory(title=title, **kwargs) or ""
    root.destroy()
    sys.stdout.buffer.write(path.encode("utf-8"))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()