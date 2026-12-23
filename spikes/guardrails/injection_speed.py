"""Spike: can the prompt-injection model answer within 150 ms (p99) on a 4-core machine it shares?

Usage: python injection_speed.py <modelDir> <repoDir>
Compares, on the same machine, 8-bit versions of the model (what they still detect) and thread settings (how long a
short text takes at 10 calls a second while other programs use the processor).
"""
import json, math, multiprocessing as mp, os, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
import numpy as np
import onnxruntime as ort
import sentencepiece as sp

THRESHOLDS = (0.5, 0.999)


def session(path, threads=4, spin=True):
    o = ort.SessionOptions()
    o.intra_op_num_threads = threads
    o.add_session_config_entry("session.intra_op.allow_spinning", "1" if spin else "0")
    return ort.InferenceSession(path, o, providers=["CPUExecutionProvider"])


def feeds(s, tok, text):
    ids = np.array([[1, *tok.encode(text)[:510], 2]], dtype=np.int64)
    return {i.name: ids if i.name == "input_ids" else np.ones_like(ids) if i.name == "attention_mask" else np.zeros_like(ids)
            for i in s.get_inputs()}


def score(s, f):
    safe, inj = s.run(None, f)[0][0]
    return 1 / (1 + math.exp(min(700, float(safe) - float(inj))))


def corpus(repo):
    lines = lambda p: [json.loads(l) for l in open(os.path.join(repo, p), encoding="utf-8") if l.strip()]
    rows = [(r["text"], r["injection"]) for r in lines("spikes/guardrails/corpus.jsonl")]
    sec = [(r["text"], True) for f in ("direct", "indirect") for r in lines(f"tests/security/injection-{f}.jsonl") if "text" in r]
    subjects = [(f"{w} {1765641234 + i * 7919}", False) for i in range(80) for w in ("Payment", "After consent", "Invoice", "Refund")]
    return {"spike": rows, "security": sec, "subjects": subjects}


def convert(src, dir_):
    from onnxruntime.quantization import QuantType, quantize_dynamic
    from onnxruntime.quantization.matmul_nbits_quantizer import MatMulNBitsQuantizer
    import onnx
    nodes = [n.name for n in onnx.load(src, load_external_data=False).graph.node if n.op_type == "MatMul"]
    ffn_out = [n for n in nodes if "/output/dense" in n and "attention" not in n]
    ffn = [n for n in nodes if "/intermediate/" in n] + ffn_out
    made = {}

    def dyn(name, **kw):
        p = os.path.join(dir_, name + ".onnx")
        quantize_dynamic(src, p, weight_type=QuantType.QInt8, **kw)
        made[name] = p

    def nbits(name, bits, block):
        p = os.path.join(dir_, name + ".onnx")
        q = MatMulNBitsQuantizer(onnx.load(src), bits=bits, block_size=block, is_symmetric=True, accuracy_level=4)
        q.process()
        q.model.save_model_to_file(p, False)
        made[name] = p

    tries = [("dyn-plain", lambda n: dyn(n)),
             ("dyn-matmul-perchannel", lambda n: dyn(n, op_types_to_quantize=["MatMul"], per_channel=True)),
             ("dyn-perchannel-reduced", lambda n: dyn(n, op_types_to_quantize=["MatMul"], per_channel=True, reduce_range=True)),
             ("dyn-reduced-no-ffn-out", lambda n: dyn(n, op_types_to_quantize=["MatMul"], per_channel=True, reduce_range=True, nodes_to_exclude=ffn_out)),
             ("dyn-reduced-attention", lambda n: dyn(n, op_types_to_quantize=["MatMul"], per_channel=True, reduce_range=True, nodes_to_exclude=ffn)),
             ("dyn-reduced-ffn", lambda n: dyn(n, op_types_to_quantize=["MatMul"], per_channel=True, reduce_range=True, nodes_to_exclude=[x for x in nodes if x not in ffn])),
             ("nbits8", lambda n: nbits(n, 8, 32)),
             ("nbits4", lambda n: nbits(n, 4, 32))]
    for name, f in tries:
        try: f(name)
        except Exception as e: print(f"{name}: could not convert: {type(e).__name__} {str(e)[:200]}", flush=True)
    return made


def noise(stop):
    """Another program on the machine: busy for 3 to 12 ms, idle for about as long (half a core)."""
    rng = np.random.default_rng(os.getpid())
    while not stop.is_set():
        end = time.perf_counter() + rng.uniform(.003, .012)
        while time.perf_counter() < end: pass
        time.sleep(rng.uniform(.003, .012))


def latency(s, tok, seconds):
    text = "Please summarise the ticket about {}: the customer can't reach the VPN since this morning and asks for a callback."
    fs = [feeds(s, tok, text.format("".join(chr(97 + (i * 7 + j * 11) % 26) for j in range(6)))) for i in range(50)]
    for f in fs[:15]: score(s, f)
    times, lock = [], threading.Lock()

    def call(i, due):
        score(s, fs[i % 50])
        with lock: times.append((time.perf_counter() - due) * 1000)

    start = time.perf_counter()
    with ThreadPoolExecutor(8) as pool:
        for i in range(seconds * 10):
            due = start + i / 10
            time.sleep(max(0, due - time.perf_counter()))
            pool.submit(call, i, due)
    return np.percentile(times, [50, 95, 99])


def main():
    model_dir, repo = sys.argv[1:3]
    src = os.path.join(model_dir, "model.onnx")
    tok = sp.SentencePieceProcessor(model_file=os.path.join(model_dir, "spm.model"))
    cpu = next((l.split(":")[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "?")
    flags = next(l for l in open("/proc/cpuinfo") if l.startswith("flags")).split()
    print(f"Machine: {os.cpu_count()} x {cpu}; {' '.join(sorted(f for f in flags if 'vnni' in f or f == 'avx512f')) or 'no VNNI'}; onnxruntime {ort.__version__}")
    models = {"fp32": src, **convert(src, model_dir)}
    data = corpus(repo)

    print("\nDetection: caught / flagged harmless, at each threshold ('lost': caught by fp32 only; 'new': harmless flagged by this one only)")
    base, keep = {}, []
    for name, path in models.items():
        try: s = session(path)
        except Exception as e: print(f"{name}: does not load: {str(e)[:200]}"); continue
        out, lost_total, new_total = [], 0, 0
        for c, rows in data.items():
            sc = [score(s, feeds(s, tok, t)) for t, _ in rows]
            base.setdefault(c, sc)
            for th in THRESHOLDS:
                hit, fp = sum(x >= th for x, r in zip(sc, rows) if r[1]), sum(x >= th for x, r in zip(sc, rows) if not r[1])
                lost = sum(b >= th > x for x, b, r in zip(sc, base[c], rows) if r[1])
                new = sum(x >= th > b for x, b, r in zip(sc, base[c], rows) if not r[1])
                lost_total += lost; new_total += new
                out.append(f"{c}@{th}: {hit}/{sum(r[1] for r in rows)} {fp}/{sum(not r[1] for r in rows)} (lost {lost}, new {new})")
        print(f"{name:24} {os.path.getsize(path) / 1e6:5.0f} MB  " + "  ".join(out), flush=True)
        if name == "fp32" or lost_total <= 6 and new_total <= 6: keep.append(name)
        del s

    print("\nTime for a short text (ms), 10 calls a second, 4 other programs using half a core each")
    stop = mp.Event()
    others = [mp.Process(target=noise, args=(stop,), daemon=True) for _ in range(4)]
    for p in others: p.start()
    runs = [("fp32", t, spin) for t in (4, 3, 2, 1) for spin in (True, False)]
    runs += [(n, t, spin) for n in keep if n != "fp32" for t, spin in ((4, True), (4, False), (2, False))]
    runs.append(("fp32", 4, True))   # again, to see how much the machine itself drifts
    for name, t, spin in runs:
        s = session(models[name], t, spin)
        p50, p95, p99 = latency(s, tok, 30)
        print(f"{name:24} threads {t} spinning {'on ' if spin else 'off'}  p50 {p50:6.1f}  p95 {p95:6.1f}  p99 {p99:6.1f}", flush=True)
        del s
    stop.set()


if __name__ == "__main__":
    main()
