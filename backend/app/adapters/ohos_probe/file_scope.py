"""OH 文件位置仅说明调查范围，不证明文件可执行或写者身份。"""

import re

TMP_ROOT = "/data/local/tmp/"
_APP = re.compile(r"/data/app/el[1-5]/[0-9]{1,10}/(?:base|database|sharefiles)/[^/]+/.+")
_STORAGE = re.compile(r"/data/storage/el[1-5]/(?:base|database|share|distributedfiles)/.+")


def file_scope(path: str) -> str:
    if path.startswith(TMP_ROOT):
        return "temporary"
    if _APP.fullmatch(path):
        return "application"
    if _STORAGE.fullmatch(path):
        return "storage"
    return ""
