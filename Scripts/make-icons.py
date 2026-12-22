#!/usr/bin/env python3
# Draws the butterfly icons and writes every PNG of the app: the macOS app
# icon, the nine menu bar icons, the iOS app icon and the iOS document icons.
# The shapes are defined here; change them here and run the script again.
#
# Needs rsvg-convert (brew install librsvg).
#
# Usage: Scripts/make-icons.py
import glob
import json
import os
import subprocess

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Sources", "WireGuardApp")
MAC = os.path.join(ROOT, "UI/macOS/Assets.xcassets")
IOS = os.path.join(ROOT, "UI/iOS/Assets.xcassets/AppIcon.appiconset")
DOCUMENTS = os.path.join(ROOT, "Resources/DocumentIcons")

# The right half of the butterfly, around the origin; the left half mirrors it.
UPPER_WING = "M12 -18 C48 -165 175 -262 292 -236 C334 -224 312 -128 268 -58 C236 -8 128 26 14 12 Z"
LOWER_WING = "M14 24 C112 28 214 44 226 116 C234 184 176 244 122 222 C74 200 30 116 12 52 Z"
BODY = "M0 -112 C20 -112 20 -84 12 -76 C22 -50 18 60 0 128 C-18 60 -22 -50 -12 -76 C-20 -84 -20 -112 0 -112Z"
ANTENNA = "M5 -98 C18 -158 54 -198 92 -206"

# One flap of the wings while a tunnel connects: StatusBarIcon, then these
# seven images. 1 is the top of the upstroke, -0.7 the bottom of the downstroke.
FLAP = [0.55, 1, 0.7, 0.1, -0.45, -0.7, -0.4]

BACKGROUND = ('<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ff9d3f"/>'
              '<stop offset="1" stop-color="#dd4f08"/></linearGradient></defs>')


def butterfly(upper, lower, body, antenna, width):
    half = (f'<path d="{UPPER_WING}" fill="{upper}"/><path d="{LOWER_WING}" fill="{lower}"/>')
    feeler = (f'<path d="{ANTENNA}" fill="none" stroke="{antenna}" stroke-width="{width}" stroke-linecap="round"/>'
              f'<circle cx="94" cy="-206" r="{width * 1.15}" fill="{antenna}"/>')
    return (f'{half}<g transform="scale(-1 1)">{half}</g><path d="{BODY}" fill="{body}"/>'
            f'{feeler}<g transform="scale(-1 1)">{feeler}</g>')


COLOR = butterfly("#fff", "#ffe0b3", "#6b2a04", "#fff", 11)
ORANGE = butterfly("#f07a1c", "#f7ab62", "#6b2a04", "#f07a1c", 13)
BLACK = butterfly("#000", "#000", "#000", "#000", 15)


def flapping(pose):
    # The wings turn around the body and get narrower on the upstroke; the
    # body moves the other way. The antennae close when the wings come up.
    up = pose > 0
    width = 1 - 0.2 * pose if up else 1 + 0.1 * pose
    upper, lower = (-9 * pose, -6 * pose) if up else (-26 * pose, 12 * pose)
    antenna, x, y = ("M5 -98 C10 -150 24 -200 46 -232", 47, -234) if pose >= 0.3 else (ANTENNA, 94, -206)
    half = (f'<path transform="rotate({upper:.1f}) scale({width:.3f} 1)" d="{UPPER_WING}"/>'
            f'<path transform="rotate({lower:.1f}) scale({width:.3f} 1)" d="{LOWER_WING}"/>'
            f'<path d="{antenna}" fill="none" stroke="#000" stroke-width="15" stroke-linecap="round"/>'
            f'<circle cx="{x}" cy="{y}" r="17"/>')
    return f'<g transform="translate(0 {22 * pose:.1f})">{half}<g transform="scale(-1 1)">{half}</g><path d="{BODY}"/></g>'


def render(path, width, height, box, content):
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="{box}">{content}</svg>'
    subprocess.run(["rsvg-convert", "-w", str(width), "-h", str(height), "-o", path], input=svg.encode(), check=True)


def mac_app_icon():
    # Apple's grid: a rounded square of 824 points in 1024, with a soft edge below.
    art = (BACKGROUND + '<rect x="100" y="112" width="824" height="824" rx="186" opacity=".16"/>'
           '<rect x="100" y="100" width="824" height="824" rx="186" fill="url(#bg)"/>'
           f'<g transform="translate(512 508)">{COLOR}</g>')
    folder = os.path.join(MAC, "AppIcon.appiconset")
    for image in json.load(open(os.path.join(folder, "Contents.json")))["images"]:
        size = round(float(image["size"].split("x")[0]) * int(image["scale"][0]))
        render(os.path.join(folder, image["filename"]), size, size, "0 0 1024 1024", art)


def status_icons():
    icons = {"StatusBarIcon": BLACK, "StatusBarIconDimmed": f'<g opacity=".5">{BLACK}</g>'}
    for i, pose in enumerate(FLAP, start=1):
        icons[f"StatusBarIconFlap{i}"] = flapping(pose)
    for name, art in icons.items():
        for scale in (1, 2, 3):
            path = os.path.join(MAC, f"{name}.imageset", f"{name}@{scale}x.png")
            render(path, 22 * scale, 22 * scale, "-340 -340 680 680", art)


def ios_icons():
    # iOS rounds the corners itself and rejects transparency.
    art = (BACKGROUND + '<rect width="1024" height="1024" fill="url(#bg)"/>'
           f'<g transform="translate(512 512) scale(1.2)">{COLOR}</g>')
    for image in json.load(open(os.path.join(IOS, "Contents.json")))["images"]:
        if "filename" in image:
            size = round(float(image["size"].split("x")[0]) * int(image["scale"][0]))
            render(os.path.join(IOS, image["filename"]), size, size, "0 0 1024 1024", art)
    for path in glob.glob(os.path.join(DOCUMENTS, "*.png")):
        width, height = map(int, path[:-4].rsplit("_", 1)[1].split("x"))
        render(path, width, height, "-340 -340 680 680", ORANGE)


mac_app_icon()
status_icons()
ios_icons()
