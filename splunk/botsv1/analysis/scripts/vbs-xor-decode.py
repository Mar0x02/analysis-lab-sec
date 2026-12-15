#!/usr/bin/env python3
"""
Decode statis VBScript obfuscated (fungsi A9y) - versi diperbaiki.
TIDAK ada eksekusi kode, TIDAK ada request jaringan.
"""

def a9y(hex_str: str, key: str) -> str:
    """
    Replikasi fungsi A9y di VBScript:
      AxFE = Asc(Mid(key, (i Mod Len(key)) + 1, 1))
      val  = CInt("&H" & hex_pair)
      result += Chr(val XOR AxFE)
    """
    result = []
    n = len(hex_str) // 2
    for i in range(1, n + 1):
        hex_pair = hex_str[(i + i) - 2 : (i + i)]
        val = int(hex_pair, 16)
        # VBS: Mid(key, (i Mod Len(key)) + 1, 1) -> 1-based
        # Python: key[i % len(key)] -> 0-based, ekuivalen
        key_char = key[i % len(key)]
        result.append(chr(val ^ ord(key_char)))
    return "".join(result)


SAMPLES = [
    ("3C3A1D301F2D063708772930033C3C201C2D0A34203B053C0C2D", "Yo"),
    ("0B3B1D44626E7E1020055D3C20230A3B0C503D31230C3700593135344D201B53772C39173D475E2826", "QcOi4XA"),
    ("332A7B05156A211A46243629", "Drn4AW"),
    ("3C07082602241F7A383C0E3807", "Tk"),
    ("013B183400023A", "EQiWw"),
    ("14630811720C14", "XU3"),
    ("2E38122329103E1725683B1C3D19123701", "FcQqQ"),
    ("0D0E1E", "KJ"),
    ("1F59242828", "OM8J"),
    ("0D354C3D356B567A0F6B6B", "VoL8XF"),
    ("652840353A542512023C5B3D572F27", "S5I2A"),
    ("033125365F3D213E326A68030210121060", "NNXFD0"),
    ("2A2F0E", "TmjZ8d"),
    ("07351B31556E40785D6F5D735D6F5E715B6F5E795D6E02291B33412B1F26", "Ao"),
    ("1439190A24", "AFXwm"),
    ("371038301A716C5F7B6644", "LUi"),
    ("03510A3B3A51146F105F163B365E0C", "OS0x"),
    ("4A330F3F", "WdGbOGp"),
    ("262B081420010C453521141407", "Iqxkf"),
    ("1023287B163629755C0D6C06270F1E01536C6E7551", "UsNL"),
]


def main():
    print("=== Decoded VBS strings ===\n")
    for hex_str, key in SAMPLES:
        try:
            decoded = a9y(hex_str, key)
            print(f"[{key}] -> {decoded}")
        except Exception as e:
            print(f"[{key}] ERROR: {e}")


if __name__ == "__main__":
    main()