"""在线 UI 动作臂与离线、标签驱动的风险校准。"""
from __future__ import annotations

import json
import math
import re
from collections import defaultdict
from pathlib import Path

from mobile.workbench.store import write_json

ARMS = ("privacy_dialog", "perm_allow", "profile_center", "location_service",
        "core_nav", "search_entry", "content_card", "swipe_explore")


class BanditUIController:
    def __init__(self):
        self.arms = {arm: {"count": 0, "reward": 0.0} for arm in ARMS}

    @staticmethod
    def classify_arm(action: dict) -> str:
        kind = action.get("kind") or action.get("action")
        if kind in ("consent", "checkbox"):
            return "privacy_dialog"
        if kind == "permission":
            return "perm_allow"
        if kind in ("swipe", "scroll", "monkey"):
            return "swipe_explore"
        if kind in ("back", "dismiss"):
            return "core_nav"
        label = action.get("label", "")
        for arm, pattern in (("privacy_dialog", "隐私|privacy|协议"),
                             ("profile_center", "个人|我的|账号|profile"),
                             ("location_service", "定位|附近|位置|地图|location|map"),
                             ("search_entry", "搜索|查找|search"),
                             ("core_nav", "首页|导航|设置|菜单|home|menu")):
            if re.search(pattern, label, re.I):
                return arm
        return "content_card"

    @property
    def total(self):
        return sum(a["count"] for a in self.arms.values())

    def ucb_bonus(self, arm: str) -> float:
        n, reward = self.arms[arm]["count"], self.arms[arm]["reward"]
        return reward / max(n, 1) + 1.2 * math.sqrt(math.log1p(self.total) / (n + 1))

    def update(self, arm: str, reward: float):
        self.arms[arm]["count"] += 1
        self.arms[arm]["reward"] += reward

    def summary(self) -> dict:
        return {"algorithm": "UCB1", "total": self.total,
                "arms": {arm: dict(stats) for arm, stats in self.arms.items()}}

    def save(self, path: Path):
        write_json(path, self.summary())

    @classmethod
    def load(cls, path: Path):
        controller = cls()
        if path.is_file():
            controller.arms = json.loads(path.read_text("utf-8"))["arms"]
        return controller


FACTOR_SPECS = [("sensitivity", "数据敏感度", 1.0), ("path", "危害路径", 1.0),
                ("evidence", "证据强度", 1.0), ("necessity", "非必要性", 1.0),
                ("value_bonus", "实值加成", 1.0)]
HIGH_THRESHOLD = 25.0
DEFAULT_CALIBRATION_PATH = Path(__file__).with_name("rl_weights.json")


def train_reward_calibration(samples: list[dict], out_path: Path | None = None) -> dict:
    """以现有 high 档下界作二分类；同一维度、数据类型内按得分降序递减。"""
    prepared = []
    for sample in samples:
        groups = defaultdict(list)
        for f in sample["findings_factors"]:
            groups[f["dim"], f["data_type"]].append(math.prod(f[k] for k, _, _ in FACTOR_SPECS))
        prepared.append((sample["label"], [(s, i) for group in groups.values()
                                          for i, s in enumerate(sorted(group, reverse=True))]))

    def evaluate(params):
        scale = math.prod(params[:-1])
        tp = tn = fp = fn = 0
        for label, rows in prepared:
            total = sum(round(score * scale, 3) / (1 + params[-1] * i) for score, i in rows)
            high = total >= HIGH_THRESHOLD
            tp += high and label == 1
            fp += high and label == 0
            tn += not high and label == 0
            fn += not high and label == 1
        reward = tp + tn - 2 * fp - 1.5 * fn
        return reward - 0.01 * sum((v-1)**2 for v in params), reward, 2*tp / max(1, 2*tp+fp+fn)

    params = [1.0] * 6
    best, before, f1_before = evaluate(params)
    # 五个乘数只能由其乘积辨识。先搜索对称起点，跨过分类奖励的平台区。
    weights = [i / 100 for i in range(75, 136, 5)]
    alphas = [i / 100 for i in range(60, 141, 5)]
    if samples:
        for v in weights:
            trial = [v] * 5 + [1.0]
            objective = evaluate(trial)[0]
            if objective > best:
                best, params = objective, trial
        while True:
            initial = best
            for i in range(6):
                for value in (weights if i < 5 else alphas):
                    trial = params.copy()
                    trial[i] = value
                    objective = evaluate(trial)[0]
                    if objective > best:
                        best, params = objective, trial
            if best == initial:
                break
    _, after, f1_after = evaluate(params)
    result = {"enabled": bool(samples), "algorithm": "reward_guided_coordinate_search",
              "alpha_base": 1.0, "alpha_calibrated": params[-1],
              "factors": [{"key": k, "label": label, "base": base, "calibrated": value}
                          for (k, label, base), value in zip(FACTOR_SPECS, params)],
              "metrics": {"samples": len(samples), "reward_before": before, "reward_after": after,
                          "f1_before": f1_before, "f1_after": f1_after}}
    if out_path is not None:
        write_json(out_path, result)
    return result


def load_calibrated_weights(path: Path | None = None) -> dict:
    path = path or DEFAULT_CALIBRATION_PATH
    return json.loads(path.read_text("utf-8")) if path.is_file() else train_reward_calibration([])
