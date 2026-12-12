"""A failed request is shown in the chat but never becomes part of the history."""

from mycat import llm_prompt, llm_ui


class FakeDialog:
    """Just the state ``ChatDialog.on_ai_error`` and ``append_message`` touch."""

    def __init__(self, history_file) -> None:
        self.history_file = history_file
        self.messages = []
        self.message_count = 0
        self.rendered = 0

    def append_message(self, role, text, timestamp=None, persist=True) -> None:
        llm_ui.ChatDialog.append_message(self, role, text, timestamp, persist)

    def render_messages(self) -> None:
        self.rendered += 1

    def schedule_scroll(self) -> None:
        pass

    def log_request_summary(self, text, success) -> None:
        pass


def test_a_backend_error_is_shown_but_not_written_to_history(tmp_path):
    history = tmp_path / "history.txt"
    dialog = FakeDialog(history)

    llm_ui.ChatDialog.append_message(dialog, "user", "hello")
    llm_ui.ChatDialog.on_ai_error(dialog, "connection refused")

    assert [entry[0] for entry in dialog.messages] == ["user", "cat"]  # visible in the chat
    assert "connection refused" in dialog.messages[-1][1]
    stored = llm_prompt.parse_history_file(history)
    assert [entry[0] for entry in stored] == ["user"]  # and absent from what the model is sent
    assert "connection refused" not in history.read_text(encoding="utf-8")


def test_a_successful_answer_is_still_written_to_history(tmp_path):
    history = tmp_path / "history.txt"
    dialog = FakeDialog(history)

    llm_ui.ChatDialog.on_ai_success(dialog, "meow")

    assert "meow" in history.read_text(encoding="utf-8")
