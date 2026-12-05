import ollama

tools = [{
    "type": "function",
    "function": {
        "name": "block_ip",
        "description": "Temporarily block an IP address",
        "parameters": {
            "type": "object",
            "properties": {
                "ip": {"type": "string"},
                "minutes": {"type": "integer"},
            },
            "required": ["ip", "minutes"],
        },
    },
}]

resp = ollama.chat(
    model="qwen3:8b",
    messages=[{"role": "user",
               "content": "Alert: 50 failed SSH logins from 203.0.113.9 in 1 minute. Decide."}],
    tools=tools,
    think=False,
    options={"num_ctx": 4096, "temperature": 0.2},
)
print("content:", resp.message.content)
print("tool_calls:", resp.message.tool_calls)
