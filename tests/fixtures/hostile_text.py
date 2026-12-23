"""TEST FIXTURE values that real logs can hold and polite test data never does. Use them wherever text is shown,
searched, copied or written."""

HOSTILE_TEXT = {
    "reversed file name": "C:\\Users\\alex\\Downloads\\invoice\u202efdp.exe",
    "hidden space": "Contoso\u200bUpdate\ufeffService",
    "bell and escape": "name\x07with\x1b[31mcontrols",
    "markup": "<b>Reviewed</b><img src=x onerror=1>&amp;",
    "formula": '=HYPERLINK("http://example.invalid","open")',
    "quotes and slashes": "D:\\a \"b\"\\c'd\\%s{0}\\100%_",
    "very long word": "x" * 3000,
    "unbroken path": "\\\\server\\share\\" + "\\".join(f"folder{n:03}" for n in range(60)),
    "chinese": "王小明的电脑",
    "japanese and korean": "共有フォルダー 사용자",
    "arabic with digits": "مستخدم ١٢٣ alex 456",
    "hebrew mark": "משתמש\u200f (admin)",
    "vietnamese and marks": "Đặng Thị Ngọc e\u0301\u0323",
    "emoji family": "📁 \U0001f468\u200d\U0001f469\u200d\U0001f467",
    "private and missing": "\ue000\uffff",
    "half a character": "C:\\tmp\\bad\ud83dname.exe",
    "lines": "first\r\nsecond\nthird\tcell",
}
HIDDEN = "\u202e\u200b\ufeff\u200f\u200d\x07\x1b\ue000\uffff"
