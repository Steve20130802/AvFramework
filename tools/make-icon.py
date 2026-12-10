"""生成 AV Framework 应用图标（盾牌造型，多分辨率 .ico）。

用法: python make-icon.py <输出路径>
"""
import sys
from PIL import Image, ImageDraw

BG_TOP = (47, 107, 255)      # #2F6BFF 品牌蓝
BG_BOTTOM = (23, 60, 160)    # 更深的蓝，做渐变
SHIELD = (255, 255, 255)


def shield_points(w, h, inset):
    """盾牌轮廓：上方平直，两侧下收，底部尖角。"""
    left = inset
    right = w - inset
    top = inset
    bottom = h - inset
    mid = top + (bottom - top) * 0.42
    cx = w / 2
    return [
        (left, top + (bottom - top) * 0.06),
        (cx, top),
        (right, top + (bottom - top) * 0.06),
        (right, mid),
        (cx, bottom),
        (left, mid),
    ]


def render(size):
    """渲染单个尺寸；大尺寸才画细节，避免小图标糊成一团。"""
    scale = 4
    W = H = size * scale
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))

    # 圆角背景 + 竖向渐变
    grad = Image.new("RGBA", (W, H))
    gd = ImageDraw.Draw(grad)
    for y in range(H):
        t = y / max(1, H - 1)
        color = tuple(int(BG_TOP[i] + (BG_BOTTOM[i] - BG_TOP[i]) * t) for i in range(3))
        gd.line([(0, y), (W, y)], fill=color + (255,))

    mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, W - 1, H - 1], radius=int(W * 0.22), fill=255)
    img.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(img)

    # 白色盾牌描边
    inset = int(W * 0.20)
    d.polygon(shield_points(W, H, inset), fill=SHIELD)

    # 盾牌内部的勾 / 放大镜记号：用品牌蓝在盾内开口
    inner_inset = int(W * 0.30)
    d.polygon(shield_points(W, H, inner_inset), fill=BG_TOP)

    # 勾选记号
    lw = max(2, int(W * 0.075))
    cx, cy = W * 0.5, H * 0.50
    d.line(
        [(cx - W * 0.115, cy + H * 0.005), (cx - W * 0.025, cy + H * 0.095), (cx + W * 0.13, cy - H * 0.085)],
        fill=SHIELD,
        width=lw,
        joint="curve",
    )

    return img.resize((size, size), Image.LANCZOS)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "app.ico"
    sizes = [16, 24, 32, 48, 64, 128, 256]
    images = [render(s) for s in sizes]
    # 以最大尺寸保存多帧 ico
    images[-1].save(out, format="ICO", sizes=[(s, s) for s in sizes])
    print(f"written {out} with sizes {sizes}")


if __name__ == "__main__":
    main()
