from transformers import AutoModel
m = AutoModel.from_pretrained("some/model", trust_remote_code=False)  # SAFE
