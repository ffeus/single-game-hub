# -*- coding: utf-8 -*-
"""独立进程的文件选择器：避免在 HTTP 处理线程里直接操作 tkinter。"""
import sys
import tkinter as tk
from tkinter import filedialog

def main():
    title = sys.argv[1] if len(sys.argv) > 1 else "选择文件"
    spec = sys.argv[2] if len(sys.argv) > 2 else "可执行文件|*.exe|所有文件|*.*"
    initial = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None

    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
    except Exception:
        pass

    filetypes = []
    for part in spec.split(";;"):
        bits = part.split("|")
        if len(bits) >= 2:
            filetypes.append((bits[0], bits[1]))

    kwargs = dict(title=title, filetypes=filetypes)
    if initial:
        kwargs["initialdir"] = initial
    path = filedialog.askopenfilename(**kwargs) or ""
    root.destroy()
    sys.stdout.buffer.write(path.encode("utf-8"))
    sys.stdout.buffer.flush()

if __name__ == "__main__":
    main()