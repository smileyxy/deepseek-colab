"""System tray controller (pystray) with live GPU/countdown/balance tooltip and quick actions."""
import threading
import time

try:
    import pystray
    from PIL import Image, ImageDraw
    HAS_TRAY = True
except ImportError:
    HAS_TRAY = False


def render_tray_icon(state='off', size=64):
    """Draw dynamic Precision Optical Reticle tray icon with state-coded core & corner pip."""
    palette = {
        'ready': ((52, 211, 153, 255), (16, 185, 129, 255)),
        'starting': ((96, 165, 250, 255), (56, 189, 248, 255)),
        'stopping': ((251, 191, 36, 255), (245, 158, 11, 255)),
        'off': ((226, 232, 240, 255), (100, 116, 139, 255)),
    }
    key = 'ready' if str(state).startswith('ready') else state
    core_col, dot_col = palette.get(key, palette['off'])
    try:
        from desktop import icon_gen
        return icon_gen.draw_icon(size=size, core_color=core_col, status_color=dot_col)
    except Exception:
        img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        d.rounded_rectangle([4, 4, size - 4, size - 4], radius=14, fill=(20, 27, 36, 255), outline=(226, 232, 240, 255), width=3)
        d.ellipse([18, 18, size - 18, size - 18], fill=dot_col)
        return img


def format_tooltip(status_dict, balance=None, model_gen='1214'):
    st = (status_dict or {}).get('state', 'off')
    if str(st).startswith('ready'):
        bal_txt = ('%.2f CU' % balance) if balance is not None else '-- CU'
        if (status_dict or {}).get('idle_enabled') is False or float((status_dict or {}).get('idle_stop_min') or 0) <= 0:
            return 'DeepSeek %s | 运行中 (空闲退租已关) | %s' % (model_gen, bal_txt)
        idle_s = int((status_dict or {}).get('idle_s') or 0)
        limit_s = int(float((status_dict or {}).get('idle_stop_min') or 10) * 60)
        rem = max(0, limit_s - idle_s)
        mm, ss = divmod(rem, 60)
        return 'DeepSeek %s | 运行中 剩余 %d:%02d | %s' % (model_gen, mm, ss, bal_txt)
    if st == 'starting':
        if (status_dict or {}).get('allocated') is False:
            return 'DeepSeek %s | 排队抢卡中 (0 CU)' % model_gen
        return 'DeepSeek %s | G4 启动中' % model_gen
    if st == 'stopping':
        return 'DeepSeek %s | 正在释放 G4' % model_gen
    bal_txt = (' | %.2f CU' % balance) if balance is not None else ''
    return 'DeepSeek %s | 已释放 (0 CU)%s' % (model_gen, bal_txt)


class TrayController:
    def __init__(self, callbacks, get_state_fn):
        self.callbacks = callbacks
        self.get_state_fn = get_state_fn
        self._icon = None
        self._stop_evt = threading.Event()
        self._last_visual = None

    @property
    def is_active(self):
        return self._icon is not None

    def start(self):
        if not HAS_TRAY:
            return False
        menu = pystray.Menu(
            pystray.MenuItem('打开主控制台', lambda *_: self.callbacks['show'](), default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem('复制本地 API 地址', lambda *_: self.callbacks['copy_url']()),
            pystray.MenuItem('复制默认 API Key', lambda *_: self.callbacks['copy_key']()),
            pystray.MenuItem('开关 Cloudflare 隧道', lambda *_: self.callbacks['toggle_tunnel']()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem('立即退租释放 G4', lambda *_: self.callbacks['stop_gpu']()),
            pystray.MenuItem('彻底退出', lambda *_: self.callbacks['exit_app']()),
        )
        self._icon = pystray.Icon(
            'deepseek_colab',
            render_tray_icon('off'),
            'DeepSeek-Colab 控制台',
            menu=menu,
        )
        threading.Thread(target=self._icon.run, daemon=True).start()
        threading.Thread(target=self._poll_loop, daemon=True).start()
        return True

    def _poll_loop(self):
        while not self._stop_evt.is_set() and self._icon is not None:
            try:
                st, bal, gen = self.get_state_fn()
                state_key = (st or {}).get('state', 'off')
                self._icon.title = format_tooltip(st, bal, gen)[:127]
                vis = 'ready' if str(state_key).startswith('ready') else state_key
                if vis != self._last_visual:
                    self._last_visual = vis
                    self._icon.icon = render_tray_icon(vis)
            except Exception:
                pass
            self._stop_evt.wait(3.0)

    def notify(self, title, message):
        if self._icon is not None:
            try:
                self._icon.notify(str(message)[:240], str(title)[:60])
                return True
            except Exception:
                return False
        return False

    def stop(self):
        self._stop_evt.set()
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass
