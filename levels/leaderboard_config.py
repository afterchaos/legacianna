from levels.card_config import ROOT

TEMPLATE = ROOT / 'assets' / 'leaderboard-base.png'
REFERENCE_SIZE = (1600, 1240)
ROW_Y = 288
ROW_STEP = 84
AVATAR = (314, 26)
TEXT = {
    'name': dict(position=(362, 0), size=28, minimum=16, width=680, anchor='lm', bold=True, color='#f5f1f7'),
    'level': dict(position=(1150, 0), size=28, minimum=14, width=150, anchor='mm', bold=True, color='#e7b640'),
    'xp': dict(position=(1510, 0), size=27, minimum=14, width=265, anchor='rm', bold=True, color='#f5f1f7'),
    'position': dict(position=(310, 1172), size=23, minimum=14, width=960, anchor='lm', bold=True, color='#f5f1f7'),
    'page': dict(position=(1524, 1172), size=20, minimum=14, width=240, anchor='rm', bold=False, color='#cbc5d1'),
}
