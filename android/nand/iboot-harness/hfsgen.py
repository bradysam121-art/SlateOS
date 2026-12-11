#!/usr/bin/env python3
"""Build small, valid HFS+ volumes as seeds for the iBoot HFS+ harness.

Only what iBoot's reader looks at is filled in: the volume header, the
catalog B-tree (folder and file records, thread records), the extents
B-tree (overflow extents), and file data.  Names compare as raw UTF-16
(HFSX binary order), which is what iBoot does.

    build(files, block_size=4096, node_size=4096, frag=1) -> (image, meta)

files maps '/a/b/name' to bytes.  frag > 1 splits each file's data into
that many extents, so frag > 8 makes extents-overflow records.  meta lists
the byte ranges of metadata, for the fuzzer to aim at.
"""
import struct

ROOT_PARENT, ROOT_FOLDER, FIRST_ID = 1, 2, 16


def u16(v): return struct.pack('>H', v & 0xffff)
def u32(v): return struct.pack('>I', v & 0xffffffff)


def cat_key(parent, name):
    n = name.encode('utf-16-be')
    body = u32(parent) + u16(len(n) // 2) + n
    return u16(len(body)) + body


def fork(size, extents, block_size):
    blocks = sum(c for _, c in extents)
    out = struct.pack('>QII', size, block_size, blocks)
    ext = list(extents[:8]) + [(0, 0)] * (8 - min(8, len(extents)))
    return out + b''.join(struct.pack('>II', s, c) for s, c in ext)


def folder_rec(fid, valence):
    r = u16(1) + u16(0) + u32(valence) + u32(fid) + bytes(0x58 - 12)
    return r


def file_rec(fid, size, extents, block_size):
    r = bytearray(0xf8)
    r[0:2] = u16(2)
    r[8:12] = u32(fid)
    r[0x58:0xa8] = fork(size, extents, block_size)
    r[0xa8:0xf8] = fork(0, [], block_size)
    return bytes(r)


def thread_rec(kind, parent, name):
    n = name.encode('utf-16-be')
    return u16(kind) + u16(0) + u32(parent) + u16(len(n) // 2) + n


def node(kind, height, records, node_size, flink=0):
    """Pack one B-tree node; records are bytes (key+data already joined)."""
    body = bytearray(node_size)
    body[0:14] = struct.pack('>IIbBHH', flink, 0, kind, height, len(records), 0)
    off, offs = 14, []
    for r in records:
        if len(r) & 1:
            r += b'\0'
        offs.append(off)
        body[off:off + len(r)] = r
        off += len(r)
    offs.append(off)                         # free-space offset
    if off + 2 * len(offs) > node_size:
        raise ValueError('records do not fit the node')
    for i, o in enumerate(offs):
        body[node_size - 2 * (i + 1):node_size - 2 * i] = u16(o)
    return bytes(body)


def fits(records, node_size):
    used = 14 + sum(len(r) + (len(r) & 1) for r in records)
    return used + 2 * (len(records) + 1) <= node_size


def build_tree(leaf_items, node_size, key_of_index, max_key_len, compare=0xbc):
    """leaf_items: sorted list of (sortkey, keybytes, databytes).
    Returns the list of node images, node 0 being the header node."""
    nodes = [None]                            # 0 = header, filled last
    level, height = [], 1
    cur = []
    for item in leaf_items:
        rec = item[1] + item[2]
        if cur and not fits([x[1] + x[2] for x in cur] + [rec], node_size):
            level.append(cur)
            cur = []
        cur.append(item)
    if cur:
        level.append(cur)
    # place leaves
    first_leaf = len(nodes)
    ids = []
    for i, recs in enumerate(level):
        ids.append(len(nodes))
        nodes.append(None)
    for i, recs in enumerate(level):
        flink = ids[i + 1] if i + 1 < len(ids) else 0
        nodes[ids[i]] = node(-1, height, [k + d for _, k, d in recs], node_size, flink)
    last_leaf = ids[-1] if ids else 0
    # index levels
    entries = [(recs[0][0], recs[0][1], nid) for recs, nid in zip(level, ids)]
    while len(entries) > 1:
        height += 1
        groups, cur = [], []
        for e in entries:
            rec = key_of_index(e[1]) + u32(e[2])
            if cur and not fits([key_of_index(x[1]) + u32(x[2]) for x in cur] + [rec], node_size):
                groups.append(cur)
                cur = []
            cur.append(e)
        groups.append(cur)
        new = []
        for g in groups:
            nid = len(nodes)
            nodes.append(node(0, height, [key_of_index(x[1]) + u32(x[2]) for x in g], node_size))
            new.append((g[0][0], g[0][1], nid))
        entries = new
    root = entries[0][2] if entries else 0
    depth = height if entries else 0
    total = len(nodes)
    hdr = struct.pack('>HIIIIHHII', depth, root, len(leaf_items), first_leaf if ids else 0,
                      last_leaf, node_size, max_key_len, total, 0)
    hdr += struct.pack('>HIBBI', 0, node_size, 0, compare, 6) + bytes(64)
    hdr = hdr[:106].ljust(106, b'\0')
    mapn = (node_size - 14 - 106 - 128 - 8)
    bitmap = bytearray(mapn)
    for i in range(total):
        bitmap[i // 8] |= 0x80 >> (i % 8)
    nodes[0] = node(1, 0, [hdr, bytes(128), bytes(bitmap)], node_size)
    return nodes


def build(files, block_size=4096, node_size=4096, frag=1, signature=b'HX'):
    # folders and files with IDs
    folders = {'': ROOT_FOLDER}
    nid = FIRST_ID
    entries = []                              # (parent, name, rec)
    for path in sorted(files):
        parts = path.strip('/').split('/')
        for i in range(1, len(parts)):
            d = '/'.join(parts[:i])
            if d not in folders:
                folders[d] = nid
                nid += 1
    for d, fid in sorted(folders.items(), key=lambda x: x[1]):
        if not d:
            continue
        parent = folders['/'.join(d.split('/')[:-1])]
        entries.append(('folder', parent, d.split('/')[-1], fid))
    file_ids = {}
    for path in sorted(files):
        parts = path.strip('/').split('/')
        file_ids[path] = nid
        entries.append(('file', folders['/'.join(parts[:-1])], parts[-1], nid))
        nid += 1

    # allocation: block 0-1 reserved (header), then data, then B-trees
    next_block = -(-0x600 // block_size)          # first block after the volume header
    file_ext, overflow = {}, []
    for path in sorted(files):
        data = files[path]
        nblk = max(1, -(-len(data) // block_size))
        pieces = min(frag, nblk)
        ext, left = [], nblk
        for p in range(pieces):
            c = left // (pieces - p)
            ext.append((next_block, c))
            next_block += c + 1                # leave a hole: really fragmented
            left -= c
        file_ext[path] = ext
        fid = file_ids[path]
        start = sum(c for _, c in ext[:8])
        for i in range(8, len(ext), 8):
            chunk = ext[i:i + 8]
            key = struct.pack('>HBBII', 10, 0, 0, fid, start)
            overflow.append(((fid, 0, start), key,
                             b''.join(struct.pack('>II', s, c) for s, c in chunk).ljust(64, b'\0')))
            start += sum(c for _, c in chunk)

    # catalog
    items = []
    items.append(((ROOT_PARENT, ''), cat_key(ROOT_PARENT, 'K94'), folder_rec(ROOT_FOLDER, 0)))
    items.append(((ROOT_FOLDER, ''), cat_key(ROOT_FOLDER, ''), thread_rec(3, ROOT_PARENT, 'K94')))
    for kind, parent, name, fid in entries:
        sk = (parent, name.encode('utf-16-be'))
        if kind == 'folder':
            items.append((sk, cat_key(parent, name), folder_rec(fid, 0)))
            items.append(((fid, b''), cat_key(fid, ''), thread_rec(3, parent, name)))
        else:
            path = [p for p, i in file_ids.items() if i == fid][0]
            items.append((sk, cat_key(parent, name),
                          file_rec(fid, len(files[path]), file_ext[path], block_size)))
            items.append(((fid, b''), cat_key(fid, ''), thread_rec(4, parent, name)))
    items = [((k[0], k[1] if isinstance(k[1], bytes) else k[1].encode('utf-16-be')), kb, d)
             for k, kb, d in items]
    items.sort(key=lambda x: (x[0][0], [x[0][1][i:i + 2] for i in range(0, len(x[0][1]), 2)]))
    cat_nodes = build_tree(items, node_size, lambda k: k, 516)
    overflow.sort(key=lambda x: x[0])
    ext_nodes = build_tree(overflow, node_size, lambda k: k, 10)

    # place the B-trees
    def place(nodes):
        nonlocal next_block
        nbytes = len(nodes) * node_size
        nblk = -(-nbytes // block_size)
        start = next_block
        next_block += nblk
        return start, nblk, b''.join(nodes).ljust(nblk * block_size, b'\0')
    cat_start, cat_blk, cat_img = place(cat_nodes)
    ext_start, ext_blk, ext_img = place(ext_nodes)

    total_blocks = next_block + 1
    img = bytearray(total_blocks * block_size)
    meta = [(0x400, 0x600)]
    for path in sorted(files):
        data, pos = files[path], 0
        for s, c in file_ext[path]:
            chunk = data[pos:pos + c * block_size]
            img[s * block_size:s * block_size + len(chunk)] = chunk
            pos += c * block_size
    img[cat_start * block_size:(cat_start + cat_blk) * block_size] = cat_img
    img[ext_start * block_size:(ext_start + ext_blk) * block_size] = ext_img
    meta.append((cat_start * block_size, cat_start * block_size + len(cat_nodes) * node_size))
    meta.append((ext_start * block_size, ext_start * block_size + len(ext_nodes) * node_size))

    vh = bytearray(512)
    vh[0:2] = signature
    vh[2:4] = u16(4 if signature == b'H+' else 5)
    vh[0x28:0x2c] = u32(block_size)
    vh[0x2c:0x30] = u32(total_blocks)
    vh[0x40:0x44] = u32(nid)
    vh[0xc0:0x110] = fork(len(ext_nodes) * node_size, [(ext_start, ext_blk)], block_size)
    vh[0x110:0x160] = fork(len(cat_nodes) * node_size, [(cat_start, cat_blk)], block_size)
    img[0x400:0x600] = vh
    return bytes(img), meta


if __name__ == '__main__':
    import sys
    data = bytes(range(256)) * 64
    img, meta = build({'/System/Library/Caches/com.apple.kernelcaches/kernelcache': data,
                       '/boot/ramdisk.img3': b'R' * 9000}, frag=int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    open(sys.argv[1], 'wb').write(img)
    print(len(img), meta)
