# Annotated test file for python-huggingface-trust-remote-code. Deliberately vulnerable: do not run.
import transformers
from datasets import load_dataset
from sentence_transformers import SentenceTransformer
from transformers import AutoModelForCausalLM, AutoTokenizer, pipeline

MODEL_ID = "some-org/custom-model"

# ruleid: python-huggingface-trust-remote-code
model = AutoModelForCausalLM.from_pretrained(MODEL_ID, trust_remote_code=True)

# ruleid: python-huggingface-trust-remote-code
tokenizer = AutoTokenizer.from_pretrained(MODEL_ID, trust_remote_code=True, use_fast=True)

# ruleid: python-huggingface-trust-remote-code
generator = pipeline("text-generation", model=MODEL_ID, trust_remote_code=True)

# ruleid: python-huggingface-trust-remote-code
generator2 = transformers.pipeline(task="text-generation", model=MODEL_ID, trust_remote_code=True)

# ruleid: python-huggingface-trust-remote-code
ds = load_dataset("some-org/data", trust_remote_code=True)

# ruleid: python-huggingface-trust-remote-code
embedder = SentenceTransformer("some-org/embedder", trust_remote_code=True)


def load(name):
    # ruleid: python-huggingface-trust-remote-code
    return AutoModelForCausalLM.from_pretrained(name, device_map="auto", trust_remote_code=True)


# Pinned to a reviewed commit: the code that runs cannot change.
# ok: python-huggingface-trust-remote-code
pinned = AutoModelForCausalLM.from_pretrained(MODEL_ID, trust_remote_code=True, revision="0d3f0bd1ac6b4e4f5c09b1c1f1e0d1f0a1b2c3d4")

# A branch name is not a pin: the branch can move.
# ruleid: python-huggingface-trust-remote-code
on_branch = AutoModelForCausalLM.from_pretrained(MODEL_ID, trust_remote_code=True, revision="main")

# ok: python-huggingface-trust-remote-code
native = AutoModelForCausalLM.from_pretrained("gpt2")

# ok: python-huggingface-trust-remote-code
explicit_off = AutoTokenizer.from_pretrained(MODEL_ID, trust_remote_code=False)

# ok: python-huggingface-trust-remote-code
plain_pipeline = pipeline("sentiment-analysis")
