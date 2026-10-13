import torch, argparse
p = argparse.ArgumentParser(); p.add_argument("--ckpt"); a = p.parse_args()
model = torch.load(a.ckpt, weights_only=True)     # SAFE
