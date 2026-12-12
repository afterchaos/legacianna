import io
import unicodedata

from PIL import Image, ImageDraw, ImageFont, ImageOps

from levels import card_config as layout
from levels.rules import progression


def number(value):
    return f'{value:,}'.replace(',', '.')


def draw_text(image, value, item, sx=1, sy=1):
    draw = ImageDraw.Draw(image)
    scale = min(sx, sy)
    value = ''.join(char for char in str(value) if not unicodedata.category(char).startswith('C'))
    size, minimum, width = round(item['size'] * scale), max(1, round(item['minimum'] * scale)), item['width'] * sx
    path = layout.BOLD_FONT if item['bold'] else layout.MEDIUM_FONT
    font = ImageFont.truetype(str(path), max(1, size))
    while size > minimum and draw.textlength(value, font=font) > width:
        size -= 1
        font = ImageFont.truetype(str(path), size)
    if draw.textlength(value, font=font) > width:
        while value and draw.textlength(value + '…', font=font) > width:
            value = value[:-1]
        value += '…'
    x, y = item['position']
    draw.text((round(x * sx), round(y * sy)), value, font=font, fill=item['color'], anchor=item['anchor'])


def paste_avatar(image, avatar, position, sx=1, sy=1):
    if not avatar:
        return
    cx, cy, radius = position
    diameter = max(1, round(radius * 2 * min(sx, sy)))
    with Image.open(io.BytesIO(avatar)) as source:
        photo = ImageOps.fit(source.convert('RGBA'), (diameter, diameter), method=Image.Resampling.LANCZOS)
    mask = Image.new('L', (diameter * 4, diameter * 4))
    ImageDraw.Draw(mask).ellipse((0, 0, diameter * 4 - 1, diameter * 4 - 1), fill=255)
    mask = mask.resize((diameter, diameter), Image.Resampling.LANCZOS)
    image.paste(photo, (round(cx * sx - diameter / 2), round(cy * sy - diameter / 2)), mask)


def render_card(name, avatar, total_xp, rank, settings, *, template=None, role_name='Membro'):
    with Image.open(template or layout.TEMPLATE) as source:
        image = source.convert('RGBA')
    sx, sy = image.width / layout.REFERENCE_SIZE[0], image.height / layout.REFERENCE_SIZE[1]
    def text(key, value):
        draw_text(image, value, layout.TEXT[key], sx, sy)

    paste_avatar(image, avatar, layout.AVATAR, sx, sy)

    level, current, needed = progression(total_xp, settings)
    ratio = current / needed
    text('name', name)
    text('subtitle', layout.SUBTITLE.format(role=role_name.upper()))
    text('rank', f'#{rank:02d}' if rank is not None else '—')
    text('level', number(level))
    text('xp', f'{number(current)} / {number(needed)} XP')
    text('brand', layout.BRAND)
    text('progress', f'{int(ratio * 100)}% concluído')
    if ratio > 0:
        x1, y1, x2, y2 = layout.BAR
        box = tuple(round(value * (sx if index % 2 == 0 else sy)) for index, value in enumerate((x1, y1, x2, y2)))
        width = max(1, round((box[2] - box[0]) * ratio))
        height = max(1, box[3] - box[1])
        bar = Image.new('RGBA', (width, height))
        start, end = (tuple(bytes.fromhex(value.lstrip('#'))) for value in layout.BAR_COLORS)
        painter = ImageDraw.Draw(bar)
        for x in range(width):
            fraction = x / max(1, width - 1)
            color = tuple(round(a + (b - a) * fraction) for a, b in zip(start, end))
            painter.line((x, 0, x, height), fill=color + (255,))
        mask = Image.new('L', bar.size)
        ImageDraw.Draw(mask).rounded_rectangle((0, 0, width - 1, height - 1), radius=height // 2, fill=255)
        image.paste(bar, box[:2], mask)
    output = io.BytesIO()
    image.save(output, 'PNG')
    output.seek(0)
    return output
