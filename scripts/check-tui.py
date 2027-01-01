"""Exercise country selection without a real console on CI."""
import curses
import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"debian"))
import settings_ui

rows=settings_ui.countries({"DE":{"vless":32,"hysteria2":48},"PL":{"vless":65}},"auto",multiline=True)
labels=[label for _,label in rows]
assert labels[1].splitlines()==["DE Германия","VLESS 32 мс","HYSTERIA2 48 мс"]
for keys,expected in [(["г","е"],1),(["P","L"],2),([curses.KEY_NPAGE],2),
                      ([curses.KEY_DOWN],1),([curses.KEY_UP],2),([curses.KEY_END],2),([curses.KEY_END,curses.KEY_HOME],0)]:
    screen=MagicMock()
    screen.getmaxyx.return_value=(6,50)
    screen.get_wch.side_effect=keys+["\n"]
    assert settings_ui.choose(screen,"Страна",labels,search=True)==expected
    assert all(call.args[0]<6 for call in screen.addnstr.call_args_list)
    assert any(call.args[0]==0 and "1/3" in call.args[2] for call in screen.addnstr.call_args_list)
    assert any(call.args[0]==5 and "Esc" in call.args[2] for call in screen.addnstr.call_args_list)
print("Country TUI passed")
