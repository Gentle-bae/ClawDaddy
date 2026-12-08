#!/usr/bin/env python3
"""生成 ClawDaddy 应用图标（.ico，含多分辨率）+ PNG 预览。
设计：圆角深色底 + 琥珀色爪印（三趾+掌），呼应 AutoClaw。
"""
from PIL import Image, ImageDraw
import os

S = 256
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# 背景圆角方块（深色）
d.rounded_rectangle([8, 8, S - 8, S - 8], radius=56, fill=(23, 30, 44, 255), outline=(245, 158, 11, 255), width=6)

# 渐变爪垫（琥珀 → 橙红）：用椭圆叠加模拟
def claw_color(t):  # t: 0..1
    r = int(245 + (239 - 245) * t)
    g = int(158 + (100 - 158) * t)
    b = int(11 + (68 - 11) * t)
    return (r, g, b, 255)

# 掌垫（大椭圆）
d.ellipse([78, 118, 178, 208], fill=claw_color(0.25))
# 三趾
toes = [(96, 62, 132, 122), (109+31, 52, 145+31, 112), (163, 72, 197, 130)]
# 修正：三趾从左到右
toes = [(84, 96, 124, 156), (108, 62, 152, 126), (148, 78, 188, 140)]
for i, (x0, y0, x1, y1) in enumerate(toes):
    d.ellipse([x0, y0, x1, y1], fill=claw_color(0.05 + i * 0.12))
# 趾尖高光
d.ellipse([94, 92, 112, 112], fill=(255, 210, 120, 180))
d.ellipse([122, 76, 140, 96], fill=(255, 210, 120, 200))
d.ellipse([158, 94, 176, 114], fill=(255, 210, 120, 180))

out_dir = os.path.join(os.path.dirname(__file__), "..", "build")
os.makedirs(out_dir, exist_ok=True)

# 多分辨率 ICO
ico_path = os.path.join(out_dir, "icon.ico")
img.save(ico_path, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])

img.save(os.path.join(out_dir, "icon.png"))
print("saved:", ico_path)
