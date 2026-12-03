"""任务 PDF 报告目录：只展示当前工作空间真实生成的任务报告。"""
from __future__ import annotations


def catalog(store) -> list[dict]:
    values = []
    for task in store.list():
        path = store.task_dir(task["id"]) / "report.pdf"
        if path.is_file():
            rid = "task-" + task["id"]
            values.append({
                "id": rid,
                "title": f"{task['name']} · 审计报告",
                "kind": "task",
                "task_id": task["id"],
                "available": True,
                "created_at": task.get("updated_at"),
                "url": f"/api/reports/{rid}/file",
            })
    return values


def path_for(store, report_id: str):
    if report_id.startswith("task-"):
        task_id = report_id[5:]
        if store.get(task_id):
            return store.task_dir(task_id) / "report.pdf"
    return None
