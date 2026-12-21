"""DarkFeed poster generator - breach poster image like news graphics."""
import math, random, textwrap
from PIL import Image, ImageDraw, ImageFont, ImageFilter

W, H = 1080, 1350
RED = (215, 25, 32); DARKRED = (140, 10, 18); YELLOW = (255, 205, 0)
WHITE = (248, 248, 248); BLACK = (12, 12, 14); GREY = (190, 195, 205)

def font(size, bold=True):
    paths = ["/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
             "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
             "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf"]
    for p in paths:
        try: return ImageFont.truetype(p, size)
        except Exception: continue
    return ImageFont.load_default()

def fit_font(d, text, max_w, start, bold=True):
    size = start
    while size > 20:
        f = font(size, bold)
        if d.textlength(text, font=f) <= max_w: return f, size
        size -= 4
    return font(20, bold), 20

def wrap(d, text, fnt, max_w, max_lines=3):
    words, lines, cur = text.split(), [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if d.textlength(t, font=fnt) <= max_w or not cur: cur = t
        else: lines.append(cur); cur = w
    if cur: lines.append(cur)
    return lines[:max_lines]

def center(d, y, text, fnt, fill):
    w = d.textlength(text, font=fnt)
    d.text(((W - w) / 2, y), text, font=fnt, fill=fill)
    return y


# --- company logo ---------------------------------------------------------- #
import io, re, time, urllib.request, urllib.parse
COMPANY_DOMAINS = {
    "bank of maharashtra": "bankofmaharashtra.in", "sbi": "sbi.co.in",
    "state bank of india": "sbi.co.in", "hdfc bank": "hdfcbank.com",
    "icici bank": "icicibank.com", "axis bank": "axisbank.com",
    "kotak mahindra bank": "kotak.com", "punjab national bank": "pnbindia.in",
    "bank of baroda": "bankofbaroda.in", "canara bank": "canarabank.com",
    "union bank of india": "unionbankofindia.co.in", "yes bank": "yesbank.in",
    "idfc first bank": "idfcfirstbank.com", "paytm": "paytm.com",
    "phonepe": "phonepe.com", "razorpay": "razorpay.com", "groww": "groww.in",
    "zerodha": "zerodha.com", "deloitte": "deloitte.com",
    "google": "google.com", "microsoft": "microsoft.com", "apple": "apple.com",
    "amazon": "amazon.com", "meta": "meta.com", "facebook": "facebook.com",
    "instagram": "instagram.com", "whatsapp": "whatsapp.com",
    "netflix": "netflix.com", "spotify": "spotify.com", "uber": "uber.com",
    "air india": "airindia.com", "indigo": "goindigo.in", "irctc": "irctc.co.in",
    "aadhaar": "uidai.gov.in", "uidai": "uidai.gov.in", "isro": "isro.gov.in",
    "aiims": "aiims.edu", "apollo hospitals": "apollohospitals.com",
    "quest diagnostics": "questdiagnostics.com", "guitar center": "guitarcenter.com",
    "konami": "konami.com", "nestle": "nestle.com", "evolve bank": "getevolved.com",
    "tata": "tata.com", "infosys": "infosys.com", "wipro": "wipro.com",
    "tcs": "tcs.com", "hcltech": "hcltech.com", "tech mahindra": "techmahindra.com",
    "flipkart": "flipkart.com", "zomato": "zomato.com", "swiggy": "swiggy.com",
    "ola": "olacabs.com", "jio": "jio.com", "airtel": "airtel.in",
    "vodafone idea": "myvi.in", "bsnl": "bsnl.co.in",
}

def _fetch_bytes(url, timeout=4):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(600000), r.geturl()

def _img_from(data):
    try:
        im = Image.open(io.BytesIO(data)); im.load()
        # .ico: pick largest frame
        try:
            sizes = im.ico.sizes()
            if sizes: im.size = max(sizes)
        except Exception: pass
        if min(im.size) >= 32:
            return im.convert("RGBA")
    except Exception:
        pass
    return None

def fetch_logo(company):
    """Best-effort company logo (favicon/touch icon). None if not found."""
    name = (company or "").strip().lower()
    if not name or name in ("see headline", "unknown"):
        return None
    domains = []
    if name in COMPANY_DOMAINS:
        domains.append(COMPANY_DOMAINS[name])
    slug = re.sub(r"[^a-z0-9]", "", name)
    if slug and len(slug) >= 3:
        domains += [slug + ".com", slug + ".in"]
    deadline = time.time() + 14
    best = None
    for di, dom in enumerate(domains):
        for url in (f"https://{dom}/apple-touch-icon.png",
                    f"https://icons.duckduckgo.com/ip3/{dom}.ico",
                    f"https://www.google.com/s2/favicons?domain={dom}&sz=256"):
            if time.time() > deadline:
                return best
            try:
                data, _ = _fetch_bytes(url)
                im = _img_from(data)
                if im:
                    if min(im.size) >= 64:
                        return im
                    if best is None or min(im.size) > min(best.size):
                        best = im
            except Exception:
                continue
        # homepage apple-touch-icon (largest, first domain only)
        if di > 0 or time.time() > deadline:
            continue
        try:
            data, final = _fetch_bytes(f"https://{dom}", timeout=5)
            html = data.decode("utf-8", "ignore")
            cands = []
            for tag in re.findall(r"<link[^>]+>", html, re.I):
                if "apple-touch-icon" in tag or 'rel="icon"' in tag:
                    href = re.search(r'href="([^"]+)"', tag)
                    size = re.search(r'sizes="(\d+)x\d+"', tag)
                    if href: cands.append((int(size.group(1)) if size else 0, href.group(1)))
            for _, href in sorted(cands, reverse=True)[:3]:
                try:
                    d2, _ = _fetch_bytes(urllib.parse.urljoin(final, href))
                    im = _img_from(d2)
                    if im:
                        if min(im.size) >= 64: return im
                        if best is None or min(im.size) > min(best.size): best = im
                except Exception:
                    continue
        except Exception:
            continue
    return best

def make_poster(it, out_path):
    # background: vertical dark gradient + red glow
    img = Image.new("RGB", (W, H), (8, 10, 18))
    px = img.load()
    for y in range(H):
        t = y / H
        r = int(10 + 26 * t); g = int(14 + 4 * t); b = int(28 - 10 * t)
        for x in range(0, W, 4):
            for dx in range(4):
                if x + dx < W: px[x + dx, y] = (r, g, b)
    glow = Image.new("RGB", (W, H), (0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([W - 520, -260, W + 260, 520], fill=(120, 8, 14))
    gd.ellipse([-320, H - 520, 360, H + 220], fill=(70, 6, 12))
    img = Image.blend(img, Image.blend(img, glow.filter(ImageFilter.GaussianBlur(120)), 0.85), 0.55)
    d = ImageDraw.Draw(img, "RGBA")
    # circuit dots/lines top-right
    rnd = random.Random(42)
    for _ in range(46):
        x, y = rnd.randint(W // 2, W - 30), rnd.randint(20, 430)
        d.ellipse([x, y, x + 5, y + 5], fill=(255, 70, 70, 150))
        if rnd.random() < 0.6:
            d.line([x, y, x + rnd.randint(-90, 90), y], fill=(255, 60, 60, 90), width=2)
    # faint dot grid bottom
    for gx in range(40, W - 40, 34):
        for gy in range(H - 330, H - 60, 34):
            d.ellipse([gx, gy, gx + 4, gy + 4], fill=(255, 255, 255, 26))
    # top bar: DARKFEED + score
    d.rounded_rectangle([36, 34, 398, 92], 12, fill=(0, 0, 0, 170), outline=(255, 255, 255, 90), width=2)
    d.text((58, 47), "DARKFEED", font=font(36), fill=WHITE)
    d.text((278, 47), "LIVE", font=font(36), fill=RED)
    score_txt = f"SCORE {it.score}/100"
    sw = d.textlength(score_txt, font=font(30))
    d.rounded_rectangle([W - 36 - sw - 44, 34, W - 36, 92], 12, fill=RED)
    d.text((W - 36 - sw - 22, 47), score_txt, font=font(30), fill=WHITE)
    # stamp badge rotated
    stamp = Image.new("RGBA", (430, 130), (0, 0, 0, 0))
    sd = ImageDraw.Draw(stamp)
    sd.rounded_rectangle([6, 18, 424, 112], 16, fill=RED, outline=WHITE, width=4)
    sd.polygon([(52, 88), (88, 34), (124, 88)], outline=WHITE, width=6)
    sd.text((82, 58), "!", font=font(44), fill=WHITE)
    label = "CYBER ATTACK" if "ransom" not in it.category.lower() else "RANSOMWARE"
    if "breach" in it.category.lower(): label = "DATA BREACH"
    lf, _ = fit_font(sd, label, 260, 46)
    sd.text((140, 42), label, font=lf, fill=WHITE)
    stamp = stamp.rotate(4, expand=True, resample=Image.BICUBIC)
    img.paste(stamp, (W - 470, 108), stamp)
    d = ImageDraw.Draw(img, "RGBA")
    # company logo in white box (top-left, balances the stamp)
    logo = fetch_logo(it.company)
    if logo:
        # big circled logo, easy to spot
        cx, cy, r = 140, 212, 96
        d.ellipse([cx - r - 10, cy - r - 10, cx + r + 10, cy + r + 10], fill=(215, 25, 32, 255))
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(255, 255, 255, 255))
        lw, lh = logo.size
        scale = min(150 / lw, 150 / lh)
        logo = logo.resize((max(1, int(lw * scale)), max(1, int(lh * scale))), Image.LANCZOS)
        img.paste(logo, (cx - logo.width // 2, cy - logo.height // 2), logo)
        d = ImageDraw.Draw(img, "RGBA")
        d.ellipse([cx - r - 10, cy - r - 10, cx + r + 10, cy + r + 10], outline=(255, 255, 255, 255), width=5)
    # company name huge
    company = (it.company or "UNKNOWN").upper()
    lines = wrap(d, company, font(118), W - 90, 2)
    if len(lines) > 1 or d.textlength(company, font=font(118)) > W - 90:
        cf, cs = fit_font(d, max(lines, key=len), W - 90, 104)
        lines = wrap(d, company, cf, W - 90, 2)
    else:
        cf, cs = font(118), 118
    y = 250
    for line in lines:
        center(d, y, line, cf, WHITE); y += cs + 8
    # yellow brush bar with category
    cat = it.category.upper()
    d.polygon([(70, y + 14), (W - 50, y), (W - 70, y + 92), (50, y + 106)], fill=YELLOW)
    catf, _ = fit_font(d, cat, W - 220, 64)
    center(d, y + 22, cat, catf, BLACK)
    y += 128
    # records / headline red bar
    if it.records:
        rec = it.records.upper()
        d.rounded_rectangle([46, y, W - 46, y + 104], 18, fill=RED)
        rf, _ = fit_font(d, rec, W - 150, 58)
        center(d, y + 24, rec, rf, WHITE)
        y += 122
    # headline
    hf = font(40)
    for line in wrap(d, it.title, hf, W - 110, 3):
        center(d, y, line, hf, WHITE); y += 50
    y += 14
    # info strip date | source
    d.rounded_rectangle([46, y, W - 46, y + 86], 14, fill=(0, 0, 0, 190), outline=(255, 255, 255, 110), width=2)
    d.text((72, y + 14), "DATE", font=font(24), fill=YELLOW)
    d.text((72, y + 42), it.date[:10], font=font(32), fill=WHITE)
    d.line([W // 2 - 90, y + 14, W // 2 - 90, y + 72], fill=(255, 255, 255, 120), width=2)
    d.text((W // 2 - 60, y + 14), "SOURCE", font=font(24), fill=YELLOW)
    sf, _ = fit_font(d, it.source, W // 2 - 30, 32)
    d.text((W // 2 - 60, y + 42), it.source, font=sf, fill=WHITE)
    y += 108
    # summary white box with bullets
    bullets = []
    if it.summary:
        parts = [p.strip() for p in it.summary.replace(";", ".").split(".") if len(p.strip()) > 12]
        bullets = parts[:2]
    if it.tags:
        bullets.append("Tags: " + ", ".join(it.tags[:4]))
    if not bullets:
        bullets = [it.confidence]
    bf = font(29, bold=False)
    wrapped = [wrap(d, b, bf, W - 230, 2) for b in bullets]
    box_h = 62 + sum(max(1, len(w)) * 38 + 14 for w in wrapped)
    while wrapped and y + box_h >= H - 150:
        wrapped = wrapped[:-1]
        box_h = 62 + sum(max(1, len(w)) * 38 + 14 for w in wrapped)
    if wrapped and y + box_h < H - 150:
        d.rounded_rectangle([46, y, W - 46, y + box_h], 18, fill=(246, 246, 246, 255))
        d.text((76, y + 14), "WHAT HAPPENED", font=font(30), fill=RED)
        by = y + 60
        for blines in wrapped:
            d.ellipse([80, by + 10, 94, by + 24], fill=RED)
            for bl in blines:
                d.text((112, by), bl, font=bf, fill=(25, 25, 30)); by += 38
            by += 14
        y += box_h + 22
    # hooded silhouette bottom-right (stylized)
    hx, hy = W - 252, H - 356
    d.ellipse([hx, hy, hx + 196, hy + 222], fill=(16, 16, 22, 255), outline=(255, 60, 60, 160), width=4)
    d.ellipse([hx + 44, hy + 54, hx + 152, hy + 168], fill=(38, 30, 34, 255))
    d.polygon([(hx - 34, H - 110), (hx + 24, hy + 190), (hx + 172, hy + 190), (hx + 232, H - 110)], fill=(14, 14, 20, 255))
    # laptop + lock
    d.rounded_rectangle([hx + 18, H - 226, hx + 180, H - 126], 10, fill=(30, 32, 40, 255), outline=(255, 255, 255, 90), width=2)
    lx, ly = hx + 99, H - 184
    d.arc([lx - 24, ly - 34, lx + 24, ly + 18], 180, 360, fill=RED, width=9)
    d.rounded_rectangle([lx - 32, ly - 8, lx + 32, ly + 42], 8, fill=RED)
    d.ellipse([lx - 7, ly + 8, lx + 7, ly + 22], fill=WHITE)
    # bottom verdict yellow bar
    verdict = it.confidence.upper()
    d.polygon([(0, H - 118), (W, H - 132), (W, H - 44), (0, H - 30)], fill=YELLOW)
    vf, _ = fit_font(d, verdict, W - 160, 40)
    center(d, H - 104, verdict, vf, BLACK)
    # footer
    center(d, H - 36, f"Source: {it.source}  |  DarkFeed by Data Breach Intel", font(24, bold=False), GREY)
    img.save(out_path)
    return out_path
