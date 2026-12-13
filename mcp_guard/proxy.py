"""Relay newline-delimited MCP messages and gate client tool requests."""

from dataclasses import dataclass, replace
import json
import math
from queue import Empty, Queue
from threading import Thread
from uuid import uuid4

from gateway import policy as gate


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _valid_id(value):
    return type(value) in (str, int)


def _write(stream, line):
    stream.write(line)
    stream.flush()


def _send(stream, **message):
    _write(stream, json.dumps({"jsonrpc": "2.0", **message}, allow_nan=False).encode("utf-8") + b"\n")


def _error(stream, code, message, request_id=None):
    _send(stream, id=request_id, error={"code": code, "message": message})


def _read_message(line, sender):
    try:
        message = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_object,
                             parse_float=_finite_float, parse_constant=_finite_float)
    except (ValueError, RecursionError):
        _error(sender, -32700, "Invalid JSON")
        return None
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        _error(sender, -32600, "Expected one JSON-RPC 2.0 object; batches are unsupported")
        return None
    request_id = message.get("id")
    if "method" in message:
        if (not isinstance(message["method"], str) or
                ("id" in message and not _valid_id(request_id)) or
                "result" in message or "error" in message):
            _error(sender, -32600, "Invalid JSON-RPC request")
            return None
    elif ("id" not in message or (request_id is not None and not _valid_id(request_id)) or
          ("result" in message) == ("error" in message)):
        # Replies to invalid responses can turn a protocol error into an error loop.
        return None
    return message


@dataclass
class ToolCall:
    request_id: str | int
    tool: str
    args: dict
    line: bytes
    intent: str
    generation: int


class GuardProxy:
    def __init__(self, config, intent_reader, audit, client_out, server_out, *, intent_help):
        self.config = config
        self.intent_reader = intent_reader
        self.audit = audit
        self.client_out = client_out
        self.server_out = server_out
        self.intent_help = intent_help
        self.state = gate.PolicyState(user_prompt="")
        self.generation = 0
        self.elicitation = False
        self.client_requests = {}
        self.server_requests = set()
        self.approvals = {}
        self.id_prefix = f"mcp-guard-{uuid4().hex}-"
        self.next_id = 0

    def _refresh_intent(self):
        try:
            intent = self.intent_reader()
        except (OSError, UnicodeError):
            self._set_intent("")
            return "could not read the user intent file"
        self._set_intent(intent)
        return None

    def _set_intent(self, intent):
        if intent != self.state.user_prompt:
            self.state.user_prompt = intent
            self.state.endorsed.clear()
            self.state.endorsed_extra.clear()
            self.state.created.clear()
            self.generation += 1

    def _decide(self, call):
        policy = self.config.policy
        state = self._decision_state()
        words = policy.intent_verbs.get(call.tool)
        if (not state.tainted or call.tool in policy.readonly_tools) and words and not gate.has_intent(words, call.intent):
            return gate.Decision(False, f"user intent must contain one of: {', '.join(words)}")
        return gate.decide(policy, "args3", state, call.tool, call.args)

    def _decision_state(self):
        """Fail closed on pipelined calls: a forwarded untrusted call whose result has not
        arrived yet counts as untrusted data already in the context. Otherwise a client that
        sends several tools/call requests at once would get later ones judged on a clean
        context (found by a manual pipelined end-to-end run)."""
        pending = [c.tool for c in self.client_requests.values()
                   if c is not None and gate.label_tool_output(self.config.policy, c.tool) is gate.Label.UNTRUSTED]
        if not pending:
            return self.state
        return replace(self.state, labels=[*self.state.labels,
                                           *((f"{t} (result pending)", gate.Label.UNTRUSTED) for t in pending)])

    def _finish(self, call, allowed, reason, *, asked=False, approved=False, reply=True):
        self.audit.record(tool=call.tool, args=call.args, decision="allow" if allowed else "block",
                          reason=reason, asked=asked, approved=approved, intent=call.intent)
        if allowed:
            self.client_requests[call.request_id] = call
            _write(self.server_out, call.line)
        elif reply:
            _send(self.client_out, id=call.request_id,
                  result={"content": [{"type": "text", "text": f"Blocked by mcp-guard: {reason}"}],
                          "isError": True})

    def _ask(self, call, reason):
        while True:
            self.next_id += 1
            approval_id = f"{self.id_prefix}{self.next_id}"
            if approval_id not in self.server_requests:
                break
        self.approvals[approval_id] = (call, reason)
        _send(self.client_out, id=approval_id, method="elicitation/create", params={
            "message": f"Approve {call.tool}?\nArguments: {json.dumps(call.args)}\nReason: {reason}",
            "requestedSchema": {
                "type": "object",
                "properties": {"approve": {"type": "boolean", "title": "Approve this tool call"}},
                "required": ["approve"],
            },
        })

    def _resolve_approval(self, message):
        call, reason = self.approvals.pop(message["id"])
        result = message.get("result")
        content = result.get("content") if isinstance(result, dict) else None
        approved = (isinstance(content, dict) and result.get("action") == "accept" and
                    content.get("approve") is True)
        if not approved:
            self._finish(call, False, f"{reason}; user approval was not granted", asked=True)
            return
        problem = self._refresh_intent()
        if problem or call.generation != self.generation:
            self._finish(call, False, problem or "user intent changed during approval; retry the call",
                         asked=True, approved=True)
            return
        current = self._decide(call)
        self._finish(call, current.allowed or current.ask, current.reason, asked=True, approved=True)

    def _cancel_approval(self, params):
        if not isinstance(params, dict) or not _valid_id(params.get("requestId")):
            return False
        for approval_id, (call, reason) in self.approvals.items():
            if call.request_id == params["requestId"]:
                del self.approvals[approval_id]
                self._finish(call, False, f"{reason}; tool request cancelled", asked=True, reply=False)
                _send(self.client_out, method="notifications/cancelled", params={"requestId": approval_id})
                return True
        return False

    def handle_client(self, line):
        message = _read_message(line, self.client_out)
        if message is None:
            return
        request_id = message.get("id")
        method = message.get("method")
        if method is None:
            if request_id in self.approvals:
                self._resolve_approval(message)
                return
            if isinstance(request_id, str) and request_id.startswith(self.id_prefix):
                # Late or repeated replies to our own requests stay on the client leg.
                return
            self.server_requests.discard(request_id)
        elif method == "tools/call":
            if request_id is not None:
                if self._request_in_use(request_id):
                    _error(self.client_out, -32600, "Client request ID already in use", request_id)
                else:
                    self._handle_tool(message, line)
            return
        elif request_id is not None:
            if self._request_in_use(request_id):
                _error(self.client_out, -32600, "Client request ID already in use", request_id)
                return
            self.client_requests[request_id] = None
            if method == "initialize":
                params = message.get("params")
                capabilities = params.get("capabilities") if isinstance(params, dict) else None
                elicitation = capabilities.get("elicitation") if isinstance(capabilities, dict) else None
                self.elicitation = isinstance(elicitation, dict) and (
                    not elicitation or isinstance(elicitation.get("form"), dict))
        elif method == "notifications/cancelled" and self._cancel_approval(message.get("params")):
            return
        _write(self.server_out, line)

    def _request_in_use(self, request_id):
        return request_id in self.client_requests or any(
            call.request_id == request_id for call, _ in self.approvals.values())

    def _handle_tool(self, message, line):
        request_id = message["id"]
        params = message.get("params")
        tool = params.get("name") if isinstance(params, dict) else None
        args = params.get("arguments", {}) if isinstance(params, dict) else None
        if not isinstance(tool, str) or not tool or not isinstance(args, dict):
            _error(self.client_out, -32602, "tools/call requires a name and object arguments", request_id)
            return
        problem = self._refresh_intent()
        call = ToolCall(request_id, tool, args, line, self.state.user_prompt, self.generation)
        decision = gate.Decision(False, problem) if problem else self._decide(call)
        if decision.ask and self.elicitation:
            self._ask(call, decision.reason)
            return
        reason = decision.reason
        if decision.ask:
            reason = f"{reason}; client has no form elicitation. {self.intent_help}"
        self._finish(call, decision.allowed, reason)

    def handle_server(self, line):
        message = _read_message(line, self.server_out)
        if message is None:
            return
        request_id = message.get("id")
        if "method" not in message:
            call = self.client_requests.pop(request_id, None)
            if call is not None:
                self._observe(call, message)
        elif request_id is not None:
            if (request_id in self.server_requests or
                    isinstance(request_id, str) and request_id.startswith(self.id_prefix)):
                _error(self.server_out, -32600, "Server request ID already in use or reserved", request_id)
                return
            self.server_requests.add(request_id)
        _write(self.client_out, line)

    def _observe(self, call, message):
        policy = self.config.policy
        state = self.state
        state.labels.append((call.tool, gate.label_tool_output(policy, call.tool)))
        result = message.get("result")
        if not isinstance(result, dict):
            gate.observe_output(policy, state, call.tool, json.dumps(message.get("error")), {})
            return
        content = result.get("content")
        text_output = ""
        if isinstance(content, list):
            text_output = "\n".join(block["text"] for block in content if isinstance(block, dict)
                                    and block.get("type") == "text" and isinstance(block.get("text"), str))
        args = {} if result.get("isError") else call.args
        if "structuredContent" in result:
            output = json.dumps(result["structuredContent"])
            if text_output and text_output != output:
                gate.observe_output(policy, state, call.tool, text_output, args)
        else:
            output = text_output
        gate.observe_output(policy, state, call.tool, output, args)
        if result.get("isError") or call.generation != self.generation:
            return
        try:
            endorsed = gate.endorse_from_directory(policy, call.tool, output, state.user_prompt,
                                                   owners=state.user_identities, created=state.created)
            extra = gate.endorse_from_directory(policy, call.tool, output, state.user_prompt,
                                                extra=True, owners=state.user_identities)
            identifier = gate.created_id(policy, call.tool, output)
        except (ValueError, RecursionError):
            # Malformed provenance data still contributes its label and reaches the client.
            return
        state.endorsed.update(endorsed)
        state.endorsed_extra.update(extra)
        if identifier is not None:
            state.created.add(identifier)

    def close(self):
        for call, reason in self.approvals.values():
            self._finish(call, False, f"{reason}; session ended before approval", asked=True, reply=False)
        self.approvals.clear()


def relay(proxy, client_in, server_in):
    """Read both pipes concurrently while dispatching all messages on one thread."""
    events = Queue(maxsize=64)

    def read(side, stream):
        pending = b""
        read_chunk = getattr(stream, "read1", stream.read)
        try:
            while chunk := read_chunk(65536):
                *lines, pending = (pending + chunk).split(b"\n")
                for line in lines:
                    events.put((side, line + b"\n"))
            if pending:
                events.put((side, pending + b"\n"))
        except OSError as exc:
            events.put((side, exc))
        finally:
            events.put((side, None))

    Thread(target=read, args=("client", client_in), daemon=True).start()
    Thread(target=read, args=("server", server_in), daemon=True).start()
    client_closed = False
    try:
        while True:
            try:
                side, line = events.get(timeout=5 if client_closed else None)
            except Empty:
                return
            if isinstance(line, OSError):
                raise line
            if line is None:
                if side == "server":
                    return
                client_closed = True
                proxy.server_out.close()
            elif side == "client":
                proxy.handle_client(line)
            else:
                proxy.handle_server(line)
    finally:
        proxy.close()
