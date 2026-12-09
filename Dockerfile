FROM python:3.12-slim

# CPU-only PyTorch keeps the image small (no CUDA libraries).
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir transformers sentencepiece pyyaml redis
# Optional NER-based PII (names, addresses): uncomment and set presidio.enabled in policy.yaml
# RUN pip install --no-cache-dir presidio-analyzer && python -m spacy download en_core_web_lg

WORKDIR /app
COPY server.py dlp.py policy.yaml ./
# Mount member_id_hashes.txt and set MEMBER_ID_SALT from a Kubernetes secret at runtime.

# Bake the model into the image so pods don't download at startup.
# Prompt Guard 2 is gated: accept the Llama 4 license on Hugging Face, then build with
#   docker build --secret id=hf_token,env=HF_TOKEN -t promptguard-hook .
RUN --mount=type=secret,id=hf_token \
    HF_TOKEN=$(cat /run/secrets/hf_token) python -c "\
from transformers import AutoTokenizer, AutoModelForSequenceClassification as M; \
m='meta-llama/Llama-Prompt-Guard-2-86M'; \
AutoTokenizer.from_pretrained(m).save_pretrained('/model'); \
M.from_pretrained(m).save_pretrained('/model')"

ENV PG_MODEL=/model HF_HUB_OFFLINE=1 PORT=8000
EXPOSE 8000
USER nobody
CMD ["python", "server.py"]
