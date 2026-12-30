import struct

from ssa_patcher.files import align

def get_block_order(width, height, size):
    """Get the position of each 4x4 block of a Wii U picture, row by row."""
    columns = (width + 3) // 4
    rows = (height + 3) // 4

    # The console has two layouts, a picture uses the smallest one
    macro_width = align(columns, 32)
    macro_height = align(rows, 16)
    micro_width = align(columns, 8)
    micro_height = align(rows, 8)
    macro = micro_width * micro_height >= macro_width * macro_height
    if macro:
        stored_size = macro_width * macro_height * 16
    else:
        stored_size = micro_width * micro_height * 16
    if stored_size != size:
        raise ValueError("not stored as expected")

    order = []
    for y in range(rows):
        for x in range(columns):
            tile_x = x // 8
            tile_y = y // 8
            inside = (y & 1) | (x & 1) << 1 | (x & 2) << 1 | (x & 4) << 1 | (y & 2) << 3 | (y & 4) << 3
            if macro:
                # Tiles of 1024 bytes, spread over 8 channels (2 pipes, 4 banks) every 256 bytes
                tile = tile_y // 2 * (macro_width // 32) + tile_x // 4
                pipe = (tile_x ^ tile_y) & 1
                bank = (tile_x ^ (tile_y >> 2)) & 1
                bank |= (((tile_x >> 1) ^ (tile_y >> 1)) & 1) << 1
                order.append((tile * 4 + inside // 16) * 128 + (pipe | bank << 1) * 16 + inside % 16)
            else:
                order.append((tile_y * (micro_width // 8) + tile_x) * 64 + inside)
    return columns, order

def read_blocks(data, order):
    return [data[16 * i:16 * i + 16] for i in order]

def write_blocks(blocks, order, size):
    output = bytearray(size)
    for i, block in zip(order, blocks):
        output[16 * i:16 * i + 16] = block
    return output

def from_rgb565(value):
    r = value >> 11
    g = (value >> 5) & 63
    b = value & 31
    return (r << 3 | r >> 2, g << 2 | g >> 4, b << 3 | b >> 2)

def to_rgb565(color):
    r, g, b = color
    return (r >> 3) << 11 | (g >> 2) << 5 | b >> 3

def mix(color1, color2, weight1, weight2):
    total = weight1 + weight2
    return tuple((c1 * weight1 + c2 * weight2) // total for c1, c2 in zip(color1, color2))

def decode_cmpr(data, width, height):
    """Decode a Wii picture to rows of (r, g, b)."""
    picture = [[(0, 0, 0)] * width for y in range(height)]
    offset = 0
    for tile_y in range(0, height, 8):
        for tile_x in range(0, width, 8):
            for block in range(4):
                left = tile_x + 4 * (block % 2)
                top = tile_y + 4 * (block // 2)
                first, second, bits = struct.unpack_from(">HHI", data, offset)
                offset += 8

                color1 = from_rgb565(first)
                color2 = from_rgb565(second)
                if first > second:
                    colors = [color1, color2, mix(color1, color2, 5, 3), mix(color1, color2, 3, 5)]
                else:
                    half = mix(color1, color2, 1, 1)
                    colors = [color1, color2, half, half]

                for i in range(16):
                    x = left + i % 4
                    y = top + i // 4
                    if x < width and y < height:
                        picture[y][x] = colors[(bits >> (30 - 2 * i)) & 3]
    return picture

def encode_bc3(pixels):
    """Encode a 4x4 block of (r, g, b, a)."""
    alphas = [pixel[3] for pixel in pixels]
    high = max(alphas)
    low = min(alphas)
    if high == 0:
        return bytes(16)

    levels = [high, low]
    for i in range(1, 7):
        levels.append(((7 - i) * high + i * low) // 7)
    alpha_bits = 0
    for i, alpha in enumerate(alphas):
        distances = [abs(level - alpha) for level in levels]
        alpha_bits |= distances.index(min(distances)) << (3 * i)

    visible = [pixel[:3] for pixel in pixels if pixel[3] > 0]
    bright = to_rgb565(max(visible, key=sum))
    dark = to_rgb565(min(visible, key=sum))
    first = max(bright, dark)
    second = min(bright, dark)
    color1 = from_rgb565(first)
    color2 = from_rgb565(second)
    colors = [color1]
    if first != second:
        colors = [color1, color2, mix(color1, color2, 2, 1), mix(color1, color2, 1, 2)]
    color_bits = 0
    for i, pixel in enumerate(pixels):
        distances = []
        for color in colors:
            distances.append(sum((c1 - c2) ** 2 for c1, c2 in zip(color, pixel)))
        color_bits |= distances.index(min(distances)) << (2 * i)

    return struct.pack("<BB", high, low) + alpha_bits.to_bytes(6, "little") + struct.pack("<HHI", first, second, color_bits)

def clear_rows(igz, name, first, last):
    """Make some rows of a picture transparent."""
    width, height, pixels, size = igz.picture(name)
    columns, order = get_block_order(width, height, size)
    blocks = read_blocks(igz.data[pixels:pixels + size], order)
    for i in range(first // 4 * columns, align(last, 4) // 4 * columns):
        blocks[i] = bytes(16)

    output = bytearray(igz.data)
    output[pixels:pixels + size] = write_blocks(blocks, order, size)
    return bytes(output)

def read_letters(igz):
    letters = []
    for kind, offset in igz.objects("igCharMetrics"):
        letter = struct.unpack_from(">H", igz.data, offset + 8)[0]
        # Advance, x, y, width, height, then left, top, right, bottom in the picture
        box = list(struct.unpack_from(">9f", igz.data, offset + 12))
        letters.append((offset, letter, box))
    return letters

def crop_letters(igz, name, signs, up):
    """Get the letters of the Wii font, without the empty rows above and below."""
    width, height, pixels, size = igz.picture(name)
    colors = decode_cmpr(igz.data[pixels:pixels + size], width, height)
    alpha_width, alpha_height, pixels, size = igz.picture(name + "_alphachannel")
    alphas = decode_cmpr(igz.data[pixels:pixels + size], width, height)

    cropped = []
    for offset, letter, box in read_letters(igz):
        if letter in signs:
            continue
        left = int(box[5] * width + 0.5)
        top = int(box[6] * height + 0.5)
        right = int(box[7] * width + 0.5)
        bottom = int(box[8] * height + 0.5)
        scale = 0
        if bottom > top:
            scale = box[4] / (bottom - top)

        first = bottom
        last = bottom
        rows = [y for y in range(top, bottom) if any(alphas[y][x][0] for x in range(left, right))]
        if rows:
            first = rows[0]
            last = rows[-1] + 1
        box[2] += (first - top) * scale - up
        box[4] = (last - first) * scale

        picture = []
        for y in range(first, last):
            picture.append([colors[y][x] + (alphas[y][x][0],) for x in range(left, right)])
        cropped.append((letter, box, picture, max(0, right - left), last - first))
    return cropped

def replace_font(igz, wii_igz, recipe):
    """Put the letters of the Wii font in the Wii U one (for the accents), but keep its signs."""
    name = recipe["picture"]
    signs = [ord(sign) for sign in recipe["signs"]]
    width, height, pixels, size = igz.picture(name)
    columns, order = get_block_order(width, height, size)
    old_blocks = read_blocks(igz.data[pixels:pixels + size], order)
    old_letters = read_letters(igz)

    # The signs don't move, find the rows they use
    letters = []
    signs_top = height
    signs_bottom = 0
    for offset, letter, box in old_letters:
        if letter in signs:
            letters.append((letter, box))
            signs_top = min(signs_top, int(box[6] * height + 0.5) // 4 * 4)
            signs_bottom = max(signs_bottom, align(int(box[8] * height + 0.5), 4))

    # Place the letters in rows, the tallest first, with a border of 1 pixel
    cropped = crop_letters(wii_igz, name, signs, recipe["up"])
    cropped.sort(key=lambda letter: -letter[4])
    sheet = [[(0, 0, 0, 0)] * width for y in range(height)]
    pen_x = 0
    pen_y = 0
    row_height = 0
    for letter, box, picture, letter_width, letter_height in cropped:
        if pen_x + letter_width + 2 > width:
            pen_x = 0
            pen_y = align(pen_y + row_height, 4)
            row_height = 0
        if pen_y + letter_height + 2 > signs_top and pen_y < signs_bottom:
            pen_x = 0
            pen_y = signs_bottom
            row_height = 0
        if pen_y + letter_height + 2 > height:
            raise ValueError("no room for the letters")

        left = pen_x + 1
        top = pen_y + 1
        for y in range(letter_height):
            for x in range(letter_width):
                sheet[top + y][left + x] = picture[y][x]
        box[5] = left / width
        box[6] = top / height
        box[7] = (left + letter_width) / width
        box[8] = (top + letter_height) / height
        letters.append((letter, box))
        pen_x = align(pen_x + letter_width + 2, 4)
        row_height = max(row_height, letter_height + 2)
    if len(letters) > len(old_letters):
        raise ValueError("too many letters")

    blocks = []
    for y in range(0, height, 4):
        for x in range(0, width, 4):
            if signs_top <= y < signs_bottom:
                blocks.append(old_blocks[len(blocks)])
            else:
                blocks.append(encode_bc3([sheet[y + i // 4][x + i % 4] for i in range(16)]))

    output = bytearray(igz.data)
    output[pixels:pixels + size] = write_blocks(blocks, order, size)
    letters.sort()  # The game needs them in order
    for (offset, old_letter, old_box), (letter, box) in zip(old_letters, letters):
        struct.pack_into(">H2x9f", output, offset + 8, letter, *box)
    for kind, offset in igz.objects("igCharMetricsList"):
        if igz.u32(offset + 8) == len(old_letters):
            struct.pack_into(">I", output, offset + 8, len(letters))
    return bytes(output)
