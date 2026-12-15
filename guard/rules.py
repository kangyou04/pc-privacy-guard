from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .storage import GuardStorage, normalize_app_name, normalize_domain


@dataclass
class MatchResult:
    allowed: bool
    matched_rule: str = ""
    reason: str = ""


def domain_matches(target_domain: str, rule_domain: str) -> bool:
    """정확한 도메인 또는 하위 서브도메인만 허용한다 (suffix 스푸핑 방지)."""
    t = normalize_domain(target_domain)
    r = normalize_domain(rule_domain)
    if not t or not r:
        return False
    return t == r or t.endswith(f".{r}")


class RuleEngine:
    """허용 앱(App) 및 허용 웹(Domain) 규칙을 평가한다."""

    CATEGORY_COL = {
        "mic": "allow_mic",
        "camera": "allow_camera",
        "network": "allow_network",
    }

    def __init__(self, storage: GuardStorage) -> None:
        self.storage = storage

    def evaluate(
        self,
        *,
        category: str,
        process_name: str,
        domain: str = "",
    ) -> MatchResult:
        col = self.CATEGORY_COL.get(category)
        if not col:
            return MatchResult(allowed=False)

        norm_app = normalize_app_name(process_name)
        norm_dom = normalize_domain(domain)

        # 1) 허용 앱(프로세스명) 매칭
        if norm_app:
            for app in self.storage.list_allowed_apps():
                if app["name"] == norm_app and int(app.get(col, 0)) == 1:
                    return MatchResult(
                        allowed=True,
                        matched_rule=f"app:{app['name']}",
                        reason=f"허용 앱({app['display_name']})",
                    )

        # 2) 허용 웹(도메인) 매칭 (브라우저 활성 탭 또는 네트워크 역조회 도메인)
        if norm_dom:
            for web in self.storage.list_allowed_webs():
                if domain_matches(norm_dom, web["domain"]) and int(web.get(col, 0)) == 1:
                    return MatchResult(
                        allowed=True,
                        matched_rule=f"web:{web['domain']}",
                        reason=f"허용 웹({web['domain']})",
                    )

        return MatchResult(allowed=False)
