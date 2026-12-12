from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / 'assets' / 'rank-base.png'
BOLD_FONT = ROOT / 'assets' / 'fonts' / 'Montserrat-Bold.ttf'
MEDIUM_FONT = ROOT / 'assets' / 'fonts' / 'Montserrat-Medium.ttf'
REFERENCE_SIZE = (1600, 560)
AVATAR = (152, 168, 59)
TEXT = {
    'name': dict(position=(240, 126), size=46, minimum=20, width=1030, anchor='lt', bold=True, color='#f5f1f7'),
    'subtitle': dict(position=(240, 190), size=20, minimum=14, width=1030, anchor='lt', bold=False, color='#e7b640'),
    'rank': dict(position=(1525, 146), size=56, minimum=20, width=230, anchor='rt', bold=True, color='#e7b640'),
    'level': dict(position=(76, 306), size=78, minimum=24, width=430, anchor='lt', bold=True, color='#e7b640'),
    'xp': dict(position=(1525, 325), size=34, minimum=16, width=960, anchor='rt', bold=True, color='#f5f1f7'),
    'brand': dict(position=(76, 487), size=22, minimum=16, width=700, anchor='lt', bold=False, color='#cbc5d1'),
    'progress': dict(position=(1525, 487), size=22, minimum=14, width=500, anchor='rt', bold=False, color='#cbc5d1'),
}
BAR = (76, 402, 1524, 422)
BAR_COLORS = ('#c49330', '#ffda7f')
SUBTITLE = 'LEGACY • {role}'
BRAND = 'LEGACIANNA'
