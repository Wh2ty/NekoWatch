from soc_ai_analyzer import _build_client

client = _build_client(model="GigaChat-2-Pro")
try:
    result = client.get_models()
    for item in result.data:
        print(getattr(item, "id_", getattr(item, "id", "<unknown>")))
finally:
    close = getattr(client, "close", None)
    if callable(close):
        close()
