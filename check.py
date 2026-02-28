import re

with open('src/main.rs', 'r', encoding='utf-8') as f:
    text = f.read()

def repl(m):
    return ' ' * len(m.group(0))

text = re.sub(r'r#"(.*?)"#', repl, text, flags=re.DOTALL)
text = re.sub(r'//.*', '', text)
text = re.sub(r'/\*.*?\*/', repl, text, flags=re.DOTALL)
text = re.sub(r'"(?:\\.|[^\\"])*"', repl, text)
text = re.sub(r"'(?:\\.|[^\\'])*'", repl, text)

lines = text.split('\n')
b_curly = 0
b_paren = 0
b_square = 0
out_lines = []
for i, line in enumerate(lines, 1):
    for c in line:
        if c == '{': b_curly += 1
        elif c == '}': b_curly -= 1
        elif c == '(': b_paren += 1
        elif c == ')': b_paren -= 1
        elif c == '[': b_square += 1
        elif c == ']': b_square -= 1
    
    if 'Event::UserEvent' in line or 'match event' in line or 'event_loop.run' in line:
        out_lines.append(f'{i:4d}: C:{b_curly:3d} P:{b_paren:3d} S:{b_square:3d} | {line.strip()}')

out_lines.append(f'\nFinal curly count: {b_curly}')
out_lines.append(f'Final paren count: {b_paren}')
out_lines.append(f'Final square count: {b_square}')

with open('brace_debug.txt', 'w', encoding='utf-8') as f:
    f.write('\n'.join(out_lines))
