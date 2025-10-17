import torch
from PIL import Image
import sys

device = "cuda" if torch.cuda.is_available() else "cpu"
print("Using device:", device)

# Load model + helper
model = torch.hub.load('bryandlee/animegan2-pytorch', 'generator',
                       pretrained='face_paint_512_v2').to(device).eval()
face2paint = torch.hub.load('bryandlee/animegan2-pytorch', 'face2paint',
                            size=512, device=device)

def cartoonify(input_path, output_path="anime.jpg", weight=0.9):
    # 1) Open as PIL (face2paint expects PIL)
    img_pil = Image.open(input_path).convert("RGB")
    W, H = img_pil.size

    # 2) Run stylization (returns 512x512 PIL image)
    with torch.inference_mode():
        styled_pil = face2paint(model, img_pil, side_by_side=False)

    # 3) Match size & mode for blending
    styled_pil = styled_pil.convert("RGB").resize((W, H), Image.BICUBIC)

    # 4) Blend strength: 0.0=original, 1.0=full anime
    weight = float(weight)
    weight = max(0.0, min(1.0, weight))
    if weight >= 1.0:
        out = styled_pil
    elif weight <= 0.0:
        out = img_pil
    else:
        out = Image.blend(img_pil, styled_pil, weight)

    out.save(output_path)
    print(f"✅ Saved {output_path}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python cartoonify.py <imagefile> [outputfile]")
    else:
        cartoonify(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "anime.jpg")
