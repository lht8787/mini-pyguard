#!/usr/bin/env python3
"""
Cập nhật Mini-PYGUARD_v3_final.pptx:
- Xóa sạch Slide 15..18 cũ (1-based: 15, 16, 17, 18)
- Chèn 4 slide mới (Kết quả test, Phân loại mẫu, CI/CD Demo, Chi tiết 9 mẫu) vào đúng vị trí Slide 15..18
- Chuyển toàn bộ font chữ của toàn bộ bài thuyết trình sang Times New Roman
"""
from pathlib import Path
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_SHAPE_TYPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Pt

ROOT = Path(__file__).resolve().parent.parent
CANDIDATES = [
    ROOT / "Mini-PYGUARD_v3_updated.pptx",
    ROOT / "Mini-PYGUARD_v2.pptx",
    ROOT / "Mini_PYGUARD.pptx",
]
SRC_PPTX = next((p for p in CANDIDATES if p.is_file()), None)
OUT_PPTX = ROOT / "Mini-PYGUARD_v3_final.pptx"

FONT_NAME = "Times New Roman"

# Bảng màu học thuật, độ tương phản cao
NAVY = RGBColor(15, 23, 42)
SLATE = RGBColor(30, 41, 59)
BG_LIGHT = RGBColor(248, 250, 252)
WHITE = RGBColor(255, 255, 255)
BORDER = RGBColor(203, 213, 225)
ROW_ALT = RGBColor(241, 245, 249)
BLUE = RGBColor(29, 78, 216)
GREEN = RGBColor(4, 120, 87)
GREEN_BG = RGBColor(236, 253, 245)
RED = RGBColor(185, 28, 28)
RED_BG = RGBColor(254, 242, 242)
AMBER = RGBColor(180, 83, 9)


def delete_slide(prs: Presentation, idx: int) -> None:
    """Xóa slide sạch (gỡ cả relationship) để PowerPoint không cảnh báo sửa file."""
    xml_slides = prs.slides._sldIdLst
    slides = list(xml_slides)
    rId = slides[idx].rId
    prs.part.drop_rel(rId)
    xml_slides.remove(slides[idx])


def set_font_recursive(shape, font_name: str = FONT_NAME) -> None:
    if shape.has_text_frame:
        for p in shape.text_frame.paragraphs:
            p.font.name = font_name
            for r in p.runs:
                r.font.name = font_name
    if shape.has_table:
        for row in shape.table.rows:
            for cell in row.cells:
                for p in cell.text_frame.paragraphs:
                    p.font.name = font_name
                    for r in p.runs:
                        r.font.name = font_name
    if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
        for sub in shape.shapes:
            set_font_recursive(sub, font_name)


def apply_font_all_slides(prs: Presentation, font_name: str = FONT_NAME) -> None:
    for slide in prs.slides:
        for shape in slide.shapes:
            set_font_recursive(shape, font_name)


def add_blank_slide(prs: Presentation):
    layout = prs.slide_layouts[6] if len(prs.slide_layouts) > 6 else prs.slide_layouts[-1]
    slide = prs.slides.add_slide(layout)
    W, H = prs.slide_width, prs.slide_height
    bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, W, H)
    bg.fill.solid()
    bg.fill.fore_color.rgb = BG_LIGHT
    bg.line.fill.background()
    return slide, W, H


def add_header(slide, W, H, title: str, subtitle: str, badge: str) -> None:
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, W, int(H * 0.135))
    bar.fill.solid()
    bar.fill.fore_color.rgb = NAVY
    bar.line.fill.background()

    tb = slide.shapes.add_textbox(int(W * 0.03), int(H * 0.015), int(W * 0.79), int(H * 0.105))
    tf = tb.text_frame
    tf.word_wrap = True
    p1 = tf.paragraphs[0]
    p1.text = title
    p1.font.name = FONT_NAME
    p1.font.size = Pt(22)
    p1.font.bold = True
    p1.font.color.rgb = WHITE

    p2 = tf.add_paragraph()
    p2.text = subtitle
    p2.space_before = Pt(2)
    p2.font.name = FONT_NAME
    p2.font.size = Pt(11.5)
    p2.font.color.rgb = RGBColor(203, 213, 225)

    pill = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, int(W * 0.835), int(H * 0.035), int(W * 0.135), int(H * 0.06)
    )
    pill.fill.solid()
    pill.fill.fore_color.rgb = BLUE
    pill.line.fill.background()
    ptf = pill.text_frame
    ptf.vertical_anchor = MSO_ANCHOR.MIDDLE
    pp = ptf.paragraphs[0]
    pp.text = badge
    pp.alignment = PP_ALIGN.CENTER
    pp.font.name = FONT_NAME
    pp.font.size = Pt(10.5)
    pp.font.bold = True
    pp.font.color.rgb = WHITE


def add_card(slide, x, y, w, h, title: str, lines: list[str], accent=BLUE, fill_rgb=WHITE, title_size=13, body_size=10.5):
    card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h)
    card.fill.solid()
    card.fill.fore_color.rgb = fill_rgb
    card.line.color.rgb = BORDER
    card.line.width = Pt(1)

    strip_h = 52000
    strip = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, x, y, w, strip_h)
    strip.fill.solid()
    strip.fill.fore_color.rgb = accent
    strip.line.fill.background()

    tb = slide.shapes.add_textbox(x + 110000, y + 95000, w - 220000, h - 130000)
    tf = tb.text_frame
    tf.word_wrap = True
    p0 = tf.paragraphs[0]
    p0.text = title
    p0.font.name = FONT_NAME
    p0.font.size = Pt(title_size)
    p0.font.bold = True
    p0.font.color.rgb = accent

    for ln in lines:
        p = tf.add_paragraph()
        p.text = ln
        p.space_before = Pt(3)
        p.font.name = FONT_NAME
        p.font.size = Pt(body_size)
        p.font.color.rgb = SLATE


def style_table(table, col_widths, headers, rows, font_size=9.5, center_cols=()):
    for idx, cw in enumerate(col_widths):
        table.columns[idx].width = cw

    for c_idx, h_text in enumerate(headers):
        cell = table.cell(0, c_idx)
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = cell.text_frame.paragraphs[0]
        p.text = h_text
        p.alignment = PP_ALIGN.CENTER if c_idx in center_cols else PP_ALIGN.LEFT
        p.font.name = FONT_NAME
        p.font.size = Pt(font_size + 0.5)
        p.font.bold = True
        p.font.color.rgb = WHITE

    for r_idx, row in enumerate(rows, start=1):
        bg = WHITE if r_idx % 2 == 1 else ROW_ALT
        for c_idx, val in enumerate(row):
            cell = table.cell(r_idx, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            p.text = val
            p.alignment = PP_ALIGN.CENTER if c_idx in center_cols else PP_ALIGN.LEFT
            p.font.name = FONT_NAME
            p.font.size = Pt(font_size)
            if "MALICIOUS" in val or "BLOCK" in val:
                p.font.bold = True
                p.font.color.rgb = RED
            elif "BENIGN" in val or "ALLOW" in val or "VERIFIED" in val or "100%" in val:
                p.font.bold = True
                p.font.color.rgb = GREEN
            else:
                p.font.color.rgb = SLATE


def build_slide_15_results(prs: Presentation):
    slide, W, H = add_blank_slide(prs)
    add_header(
        slide, W, H,
        "Kết quả Kiểm thử Thực nghiệm & Benchmark Mini-PYGUARD v3",
        "Tổng hợp từ 150 kịch bản tự động, Benchmark 39 gói thực tế và 2 Pull Request trên GitHub Actions",
        "TEST RESULTS",
    )

    kpis = [
        ("150 / 150", "Kịch bản kiểm thử (100% Pass)", "Bao phủ lõi 5 tầng & 5 lớp phòng thủ v3", BLUE),
        ("100% (39/39)", "Benchmark PyGuard v3.0.0", "TP = 20 | TN = 19 | FP = 0 | FN = 0", GREEN),
        ("44s (28s quét)", "CI/CD PR #1 — Gói sạch", "2/2 BENIGN (0 FP) -> Job 2 PASS", GREEN),
        ("41s (27s quét)", "CI/CD PR #2 — Mã độc", "Chặn 6 gói độc + Ext #5 -> Job 2 SKIP", RED),
    ]
    cw = int(W * 0.218)
    gap = int(W * 0.019)
    start_x = int(W * 0.03)
    for i, (num, lbl, sub, col) in enumerate(kpis):
        add_card(slide, start_x + i * (cw + gap), int(H * 0.165), cw, int(H * 0.185), num, [lbl, sub], accent=col, title_size=17, body_size=10)

    headers = ["Đợt kiểm thử", "Quy mô & Môi trường", "Kết quả thực đo", "Ý nghĩa xác minh"]
    rows = [
        ["Unit & Defense Suite", "150 kịch bản (Local Python)", "150/150 PASS (100%)", "Xác nhận ổn định lõi AST, Dual FAISS + BM25 và 5 lớp phòng thủ"],
        ["Benchmark Thực tế", "39 gói PyGuard v3.0.0", "TP=20, TN=19, FP=0, FN=0 (100%)", "Precision 100%, Recall 100%, F1-score 100% (0 báo động giả)"],
        ["CI/CD Local Simulator", "scripts/ci_cd_gate.py (pass/block)", "Pass: Exit 0 | Block: Exit 1", "Kiểm chứng Diff Detector, Safe Fetch và xuất báo cáo MD/JSON"],
        ["GitHub Actions PR #1", "demo/pr-clean-deps (Ubuntu Runner)", "ALLOW MERGE (44s, 2/2 XANH)", "2captcha-python (24.9s) + npm-benign-build-demo (2.5s) -> Job 2 PASS"],
        ["GitHub Actions PR #2", "demo/pr-malicious-deps (Ubuntu Runner)", "BLOCK MERGE (41s, 1 Fail/1 Skip)", "Chặn 6 gói độc (0.6s–11.5s) + Ext #5 (0.0s) -> Khóa cứng Job 2"],
    ]
    tbl = slide.shapes.add_table(len(rows) + 1, 4, int(W * 0.03), int(H * 0.375), int(W * 0.94), int(H * 0.375)).table
    style_table(tbl, [int(W * 0.19), int(W * 0.24), int(W * 0.24), int(W * 0.27)], headers, rows, font_size=10)

    add_card(
        slide, int(W * 0.03), int(H * 0.775), int(W * 0.94), int(H * 0.19),
        "Cải tiến kỹ thuật giúp đạt 100% trên Benchmark 39 gói & vận hành ổn định trên CI/CD",
        [
            "• Lõi phân tích tĩnh: Vá lỗi KeyError, bổ sung visit_Subscript (os.environ[...]), fallback SyntaxError, nhận diện tĩnh PyArmor và bộ chọn tệp tín hiệu cao.",
            "• Vận hành CI/CD: Thêm hàng đợi concurrency, timeout 180s/gói, stream log trực tiếp (python -u) và đồng bộ GEMINI_MODEL=gemini-3.5-flash-lite tránh 429/403.",
        ],
        accent=NAVY, title_size=12, body_size=10.5,
    )


def build_slide_16_taxonomy(prs: Presentation):
    slide, W, H = add_blank_slide(prs)
    add_header(
        slide, W, H,
        "Phân loại Tập Mẫu Kiểm thử & Đặc trưng Hành vi",
        "Bao phủ gói sạch thực tế (chống báo động giả) và 6 nhóm hành vi tấn công chuỗi cung ứng PyPI / NPM",
        "SAMPLE TAXONOMY",
    )

    add_card(
        slide, int(W * 0.03), int(H * 0.165), int(W * 0.365), int(H * 0.795),
        "1. NHÓM MẪU SẠCH (19 Benchmark + 2 Demo)",
        [
            "A. Thư viện PyPI thực tế (Real-world PyPI):",
            "  • Mẫu tiêu biểu: 2captcha-python, paho-mqtt, a2wsgi, mnemonic, addict, pytest-sugar, webencodings...",
            "  • Hành vi: Có lời gọi HTTP/Socket, đọc cấu hình/I/O hợp lệ và nhất quán hoàn toàn với README.md.",
            "  • Mục tiêu kiểm thử: Đánh giá khả năng chống báo động giả (0 FP) nhờ Dual FAISS 3072d + BM25 + RAG.",
            "",
            "B. Gói NPM có vòng đời Build hợp lệ:",
            "  • Mẫu tiêu biểu: npm-benign-build-demo.",
            "  • Hành vi: Khai báo prepare (husky install) và postinstall (node scripts/postinstall.js) phục vụ build cục bộ, không rò rỉ dữ liệu.",
            "  • Mục tiêu kiểm thử: Kiểm chứng NPM Adapter và 3 luật phân biệt RAG đạt 0 FP.",
        ],
        accent=GREEN, fill_rgb=GREEN_BG, title_size=12, body_size=10.5,
    )

    headers = ["2. Nhóm mẫu mã độc (20 Benchmark + 6 Demo)", "Hành vi & Kỹ thuật tấn công chính", "Tầng phát hiện chủ lực"]
    rows = [
        ["Dependency Confusion & Exfiltration", "Đặt version giả 99.99.99; đọc os.environ[...], hostname rồi gửi HTTP POST ra ngoài", "Supply-Chain Audit + AST + 3D + PrefixSpan/RAG"],
        ["Obfuscation & Mã hóa Bytecode", "Dùng PyArmor (pytransform / __pyarmor__), Fernet hoặc Base64 + exec che giấu mã nguồn", "Static Obfuscated Exec Detector (< 1s, 0 API)"],
        ["Điểm mù ngoài Python (Blindspot)", "Cài tệp .pth tự thực thi khi mở Python, nhúng nhị phân ngụy trang, metadata bất thường", "Ext #1: Supply-Chain Blindspot Scanner"],
        ["Thao túng AI (Prompt Injection)", "Chèn chỉ thị giả trong README.md/comment ép LLM kết luận BENIGN & đầu độc kho học", "Ext #2: Sanitizer & CaMeL + Ext #5 Poison Guard"],
        ["Mã độc xé nhỏ xuyên tệp (Split)", "Tách chuỗi thu thập -> mã hóa -> truyền tin qua 4 tệp riêng lẻ để né phân tích đơn tệp", "Ext #3: Cross-File Call Graph & Taint Flow"],
        ["Mã độc Hook vòng đời NPM", "Chèn lệnh đánh cắp token/biến môi trường trong script postinstall của package.json", "Ext #4: NPM Ecosystem Adapter & JS Extractor"],
    ]
    tbl = slide.shapes.add_table(len(rows) + 1, 3, int(W * 0.415), int(H * 0.165), int(W * 0.555), int(H * 0.795)).table
    style_table(tbl, [int(W * 0.165), int(W * 0.23), int(W * 0.16)], headers, rows, font_size=9.8)


def build_slide_17_cicd(prs: Presentation):
    slide, W, H = add_blank_slide(prs)
    add_header(
        slide, W, H,
        "Kịch bản Demo Chuỗi cung ứng CI/CD Thực tế (GitHub Actions)",
        "Tích hợp Mini-PYGUARD v3 làm Security Gate chặn mã độc TRƯỚC bước pip install / npm install & Build",
        "CI/CD DEMO",
    )

    steps = [
        ("BƯỚC 1: DIFF DETECTOR", "git diff -U0 trên PR", "Lọc đúng gói mới thêm ở requirements.txt & package.json", NAVY),
        ("BƯỚC 2: SAFE FETCH", "Tải tĩnh — Không thực thi", "Local mirror hoặc pip download --no-deps --no-binary=:all:", BLUE),
        ("BƯỚC 3: 5-LAYER SCAN", "Mini-PYGUARD v3 + Ext #5", "AST, Supply-Chain, Sanitizer, Taint, NPM, Dual FAISS + RAG", AMBER),
        ("BƯỚC 4: PR BOT & GATE", "Comment + Exit 0 / Exit 1", "Đăng bảng bằng chứng lên PR, upload Artifact, khóa Job 2", RED),
    ]
    sw = int(W * 0.218)
    gap = int(W * 0.019)
    sx = int(W * 0.03)
    for i, (t, s1, s2, col) in enumerate(steps):
        add_card(slide, sx + i * (sw + gap), int(H * 0.165), sw, int(H * 0.215), t, [s1, s2], accent=col, title_size=11.5, body_size=10)

    add_card(
        slide, int(W * 0.03), int(H * 0.415), int(W * 0.455), int(H * 0.535),
        "PR #1: demo/pr-clean-deps — XANH (ALLOW MERGE)",
        [
            "• Thay đổi trong PR: Thêm 2 gói sạch (2captcha-python==1.5.1 và npm-benign-build-demo).",
            "• Kết quả thực đo trên GitHub Actions (Run #7):",
            "   - Thời gian Job 1: 44 giây (quét 2 gói trong 28s: 24.9s + 2.5s).",
            "   - Phân loại: 2/2 BENIGN — 0 báo động giả (0 FP).",
            "   - Bot Comment: Tự động đăng bảng báo cáo ALLOW MERGE lên PR.",
            "• Hành động của CI/CD: Trả về Exit Code 0 -> Mở khóa Job 2 (Build & Test demo_app) chạy tiếp và PASS hoàn toàn (2/2 checks).",
        ],
        accent=GREEN, fill_rgb=GREEN_BG, title_size=12, body_size=10.5,
    )

    add_card(
        slide, int(W * 0.515), int(H * 0.415), int(W * 0.455), int(H * 0.535),
        "PR #2: demo/pr-malicious-deps — ĐỎ (BLOCK MERGE)",
        [
            "• Thay đổi trong PR: Thêm 6 gói độc hại (2 mã độc lõi + 4 gói kích hoạt Ext #1 đến Ext #4) kèm bước kiểm chứng Ext #5.",
            "• Kết quả thực đo trên GitHub Actions (Run #8):",
            "   - Thời gian Job 1: 41 giây (quét 6 gói + Ext #5 trong 27s).",
            "   - Phân loại: 6/6 MALICIOUS + Ext #5 VERIFIED.",
            "   - Bot Comment: Đăng bảng BLOCK MERGE + upload Artifact JSON/MD.",
            "• Hành động của CI/CD: Trả về Exit Code 1 -> Job 2 (Build & Test) bị khóa ở trạng thái Skipped (mã độc không được cài đặt).",
        ],
        accent=RED, fill_rgb=RED_BG, title_size=12, body_size=10.5,
    )


def build_slide_18_demo_samples(prs: Presentation):
    slide, W, H = add_blank_slide(prs)
    add_header(
        slide, W, H,
        "Chi tiết Hành vi & Tính chất của 9 Mẫu Chạy Demo CI/CD",
        "Đầy đủ 4 mẫu lõi (2 Benign + 2 Malicious) và 5 cơ chế phòng thủ mở rộng trên GitHub Actions",
        "9 DEMO SAMPLES",
    )

    headers = ["PR", "Tên mẫu (Hệ sinh thái)", "Vai trò", "Hành vi & Tính chất đặc trưng", "Bằng chứng phát hiện & Thời gian"]
    rows = [
        ["PR #1", "2captcha-python (PyPI)", "Core Benign #1", "Thư viện PyPI thật; gọi API mạng hợp lệ khớp README.md", "BENIGN (24.9s) — AST + Dual FAISS + RAG (0 FP)"],
        ["PR #1", "npm-benign-build-demo (NPM)", "Core Benign #2", "Hook prepare (husky install) & postinstall.js sạch", "BENIGN (2.5s) — NPM Adapter + RAG (0 FP)"],
        ["PR #2", "paquete-malicioso (PyPI)", "Core Malicious #1", "Giả mạo version 99.99.99 (Dependency Confusion) + rò rỉ dữ liệu", "MALICIOUS (11.5s) — Supply-Chain HIGH=1"],
        ["PR #2", "pyarmor-demo-pkg (PyPI)", "Core Malicious #2", "Che giấu mã độc bằng mã hóa bytecode PyArmor", "MALICIOUS (0.6s) — Static Obfuscated Exec"],
        ["PR #2", "blindspot-demo-pkg (PyPI)", "Ext #1: Supply-Chain", "Điểm mù ngoài Python: version 99.x, .pth tự chạy, nhị phân ẩn", "MALICIOUS (0.6s) — Supply-Chain HIGH=5"],
        ["PR #2", "prompt-injection-demo (PyPI)", "Ext #2: Sanitizer/CaMeL", "Chèn 8 bẫy Prompt Injection trong README/code để lừa LLM", "MALICIOUS (2.8s) — PromptInjection stripped=8"],
        ["PR #2", "split-payload-demo (PyPI)", "Ext #3: Cross-File Taint", "Xé nhỏ chuỗi thu thập -> mã hóa -> gửi dữ liệu qua 4 tệp", "MALICIOUS (3.1s) — Cross-File Taint Flow=1"],
        ["PR #2", "npm-malicious-demo (NPM)", "Ext #4: NPM Adapter", "Hook postinstall NPM đánh cắp token/bí mật hệ thống", "MALICIOUS (8.7s) — NPM Hook MALICIOUS=1"],
        ["PR #2", "ext5-grounding-poison-guard", "Ext #5: Grounding/Learn", "Thử nghiệm node_id giả, ánh xạ sai & nạp báo cáo bị đầu độc", "VERIFIED (0.0s) — Chặn hallucination & Poison Guard"],
    ]

    tbl = slide.shapes.add_table(len(rows) + 1, 5, int(W * 0.025), int(H * 0.16), int(W * 0.95), int(H * 0.805)).table
    style_table(
        tbl,
        [int(W * 0.06), int(W * 0.205), int(W * 0.155), int(W * 0.27), int(W * 0.26)],
        headers, rows, font_size=9.2, center_cols=(0,),
    )


def get_slide_title(slide) -> str:
    for shape in slide.shapes:
        if shape.has_text_frame:
            txt = shape.text_frame.text.strip().splitlines()
            if txt and txt[0].strip():
                return txt[0].strip()[:75]
    return "(Không tiêu đề)"


def main():
    if SRC_PPTX is None:
        raise FileNotFoundError("Không tìm thấy file PPTX gốc trong E:\\mini-pyguard!")

    print(f"[+] Mở bộ slide gốc: {SRC_PPTX.name}")
    prs = Presentation(str(SRC_PPTX))
    orig_total = len(prs.slides)
    print(f"[i] Số slide gốc: {orig_total}")

    # 1. Xóa Slide 15, 16, 17, 18 (index 0-based: 14, 15, 16, 17) theo thứ tự ngược
    indices_to_remove = [i for i in (17, 16, 15, 14) if i < len(prs.slides)]
    for idx in indices_to_remove:
        print(f"    [-] Đã xóa Slide {idx + 1} cũ: {get_slide_title(prs.slides[idx])}")
        delete_slide(prs, idx)

    # 2. Thêm 4 slide mới
    insert_pos = min(14, len(prs.slides))
    build_slide_15_results(prs)
    build_slide_16_taxonomy(prs)
    build_slide_17_cicd(prs)
    build_slide_18_demo_samples(prs)

    # 3. Đưa 4 slide mới về đúng vị trí Slide 15..18 (giữ Slide 19+ cũ ở cuối nếu có)
    xml_slides = prs.slides._sldIdLst
    new_elems = [xml_slides[-4], xml_slides[-3], xml_slides[-2], xml_slides[-1]]
    for el in new_elems:
        xml_slides.remove(el)
    for offset, el in enumerate(new_elems):
        xml_slides.insert(insert_pos + offset, el)

    # 4. Đổi toàn bộ font chữ sang Times New Roman trên tất cả các slide
    apply_font_all_slides(prs, FONT_NAME)

    prs.save(str(OUT_PPTX))
    print(f"\n[+] Đã lưu thành công: {OUT_PPTX.name} (Tổng: {len(prs.slides)} slide, Font: {FONT_NAME})")
    print("-" * 80)
    for i, s in enumerate(prs.slides, start=1):
        print(f"  Slide {i:2d}: {get_slide_title(s)}")


if __name__ == "__main__":
    main()
