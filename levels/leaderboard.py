import io

from PIL import Image

from levels import leaderboard_config as layout
from levels.card import draw_text, number, paste_avatar
from levels.rules import progression


def render_leaderboard(entries, own_profile, settings, page=0, *, template=None):
    with Image.open(template or layout.TEMPLATE) as source:
        image = source.convert('RGBA')
    sx, sy = image.width / layout.REFERENCE_SIZE[0], image.height / layout.REFERENCE_SIZE[1]
    for index, entry in enumerate(entries[:10]):
        y = layout.ROW_Y + index * layout.ROW_STEP
        paste_avatar(image, entry.get('avatar'), (layout.AVATAR[0], y, layout.AVATAR[1]), sx, sy)
        name = f'#{page * 10 + index + 1} • {entry["name"]}' if page else entry['name']
        values = dict(name=name, level=number(progression(entry['total_xp'], settings)[0]), xp=number(entry['total_xp']))
        for key, value in values.items():
            item = layout.TEXT[key]
            draw_text(image, value, {**item, 'position': (item['position'][0], y)}, sx, sy)
    rank = own_profile['rank']
    position = f'#{number(rank)} • {number(own_profile["total_xp"])} XP' if rank is not None else 'Você ainda não tem posição'
    draw_text(image, position, layout.TEXT['position'], sx, sy)
    draw_text(image, f'Página {page + 1}', layout.TEXT['page'], sx, sy)
    output = io.BytesIO()
    image.save(output, 'PNG')
    output.seek(0)
    return output
