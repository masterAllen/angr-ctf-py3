# Angr 初步学习二

例题 [3, 7] 全都是来处理特殊的 `scanf`，之前一些题目都是 `scanf('%8s', str)`，这种形式 angr 可以处理，但是如果变成`scanf('%d %d %d', &a, &b, &c)`这种，那么 angr 就无能为力了。

## angr_003
首先查看源码，主要区别就是输入变成了 `scanf('%d %d %d', &a, &b, &c)`。
```cpp
int main()
{
  int v3; // ebx
  int v4; // eax
  int v5; // edx
  int v6; // ST1C_4
  unsigned int v7; // ST14_4
  unsigned int v9; // [esp+8h] [ebp-10h]
  int v10; // [esp+Ch] [ebp-Ch]

  printf("Enter the password: ");
  v4 = get_user_input();
  v6 = v5;
  v7 = complex_function_1(v4);
  v9 = complex_function_2(v3);
  v10 = complex_function_3(v6);
  if ( v7 || v9 || v10 )
    puts("Try again.");
  else
    puts("Good Job.");
  return 0;
}
int get_user_input()
{
  int v1; // [esp+0h] [ebp-18h]
  int v2; // [esp+4h] [ebp-14h]
  int v3; // [esp+8h] [ebp-10h]
  unsigned int v4; // [esp+Ch] [ebp-Ch]

  v4 = __readgsdword(0x14u);
  __isoc99_scanf("%x %x %x", &v1, &v2, &v3);
  return v1;
}
```
观察输入之后的汇编代码，发现是输入是输入到寄存器里去了。
```
; get_user_input
.text:08048834                 call    ___isoc99_scanf
.text:08048839                 add     esp, 10h
.text:0804883C                 mov     eax, [ebp+var_18]
.text:0804883F                 mov     edx, [ebp+var_14]
.text:08048842                 mov     ebx, edx
.text:08048844                 mov     edx, [ebp+var_10]

; main
.text:0804887C                 call    get_user_input
.text:08048881                 mov     [ebp+var_14], eax
.text:08048884                 mov     [ebp+var_10], ebx
.text:08048887                 mov     [ebp+var_C], edx
```
直接看代码即可，照葫芦画瓢。主要就是我们直接从输入函数之后开始分析，同时手动让寄存器和 angr 中的 vector 进行绑定。
```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/03_angr_symbolic_registers'
    project = angr.Project(path_to_binary)

    # 这题不同的是，需要处理 scanf 
    # 1. 要从这条语句后开始执行
    # 2. 需要将寄存器和 vector 绑定，最后可以从中得到应该的输入
    start_address = 0x8048881  # :integer (probably hexadecimal)
    initial_state = project.factory.blank_state(addr=start_address)

    # Create a symbolic bitvector for register value  
    password_size_in_bits = 32  # :integer
    password0 = claripy.BVS('password0', password_size_in_bits)
    password1 = claripy.BVS('password1', password_size_in_bits)
    password2 = claripy.BVS('password2', password_size_in_bits)

    # Set a register to a symbolic value. 
    initial_state.regs.eax = password0
    initial_state.regs.ebx = password1
    initial_state.regs.edx = password2

    simulation = project.factory.simgr(initial_state)
    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return b'Good Job.' in stdout_output:
    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return b'Try again.' in stdout_output:
    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        # 解析获取寄存器应该为多少
        solution0 = format(solution_state.solver.eval(password0), 'x')
        solution1 = format(solution_state.solver.eval(password1), 'x')
        solution2 = format(solution_state.solver.eval(password2), 'x')
        print(solution0 + " " + solution1 + " " + solution2)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```

## angr_004
这题就是变量输入到的是栈上。
```cpp
int handle_user()
{
  int result; // eax
  int v1; // [esp+8h] [ebp-10h]
  int v2; // [esp+Ch] [ebp-Ch]

  __isoc99_scanf("%u %u", &v2, &v1);
  v2 = complex_function0(v2);
  v1 = complex_function1(v1);
  if ( v2 == 0x89D0EED8 && v1 == 0x21085E9 )
    result = puts("Good Job.");
  else
    result = puts("Try again.");
  return result;
}
```
查看 scanf 前后的汇编代码，变量是输入到栈上。
```
; scanf()
.text:0804869D                 lea     eax, [ebp+var_10]
.text:080486A0                 push    eax
.text:080486A1                 lea     eax, [ebp+var_C]
.text:080486A4                 push    eax
.text:080486A5                 push    offset aUU      ; "%u %u"
.text:080486AA                 call    ___isoc99_scanf

; complex_function0()
.text:080486AF                 add     esp, 10h
.text:080486B2                 mov     eax, [ebp+var_C]
.text:080486B5                 sub     esp, 0Ch
.text:080486B8                 push    eax
.text:080486B9                 call    complex_function0
```
同样的，我们需要从 scanf 之后开始分析。上一题可以对寄存器直接赋值，但是我们这里要求对 [ebp-0x0c] 和 [ebp-0x10] 进行赋值，有点麻烦了。
其实一点也不麻烦，因为我们从 scanf 之后开始分析，所以 ebp 和 esp 是相等的，所以我们要对 [ebp-0x0c] 和 [ebp-0x10] 进行赋值，
那么可以先 `sub esp, 0x08`，然后此时 `push` 我们想的值，不就等于 [ebp-0x0c] 最终赋值成功了吗，具体看代码实现。
```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/04_angr_symbolic_stack'
    project = angr.Project(path_to_binary)

    start_address = 0x080486B2
    initial_state = project.factory.blank_state(addr=start_address)

    # 先让 ebp = esp，然后 sub esp,0x8，此时 push 就相当于赋值到 [ebp-0x0c]
    initial_state.regs.ebp = initial_state.regs.esp
    initial_state.regs.esp -= 0x08

    password0 = claripy.BVS('password0', 32)
    password1 = claripy.BVS('password1', 32)
    initial_state.stack_push(password0)
    initial_state.stack_push(password1)

    simulation = project.factory.simgr(initial_state)
    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return b'Good Job.\n' in stdout_output:
    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return b'Try again.\n' in stdout_output:
    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        solution0 = (solution_state.solver.eval(password0))
        solution1 = (solution_state.solver.eval(password1))
        print( solution0, solution1)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```

## angr_005
修改后源码如下
```cpp
int main()
{
  int i; // [esp+Ch] [ebp-Ch]

  memset(unk_8E72E40, 0, 0x21u);
  printf("Enter the password: ");
  __isoc99_scanf("%8s %8s %8s %8s", &unk_8E72E40, &unk_8E72E48, &unk_8E72E50, &unk_8E72E58);
  for ( i = 0; i <= 31; ++i )
    *(_BYTE *)(i + 0x8E72E40) = complex_function(*(char *)(i + 0x8E72E40), i);
  if ( !strncmp(unk_8E72E40, "JMYRRMYAURVKUCAHCRRUMMHRJNTZZJDZ", 0x20u) )
    puts("Good Job.");
  else
    puts("Try again.");
  return 0;
}
```
这道题就是输入到 BSS 段，所以变量的地址我们是知道的，所以和对寄存器赋值一样，非常简单非常简单。
```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/05_angr_symbolic_memory'
    project = angr.Project(path_to_binary)

    # 0x0804861C: after scanf()
    start_address = 0x0804861C
    initial_state = project.factory.blank_state(addr=start_address)

    # scanf("%8s %8s %8s %8s").
    # 本题的变量都在 BSS 段上
    # 1. 所以本题还是比较简单的，因为输入的变量的地址都是已知的
    # 2. 将这些地址和 data 绑定，然后分析，最后得到这些 data 
    password_size_in_bits = 64
    password0 = claripy.BVS('password0', password_size_in_bits)
    password1 = claripy.BVS('password1', password_size_in_bits)
    password2 = claripy.BVS('password2', password_size_in_bits)
    password3 = claripy.BVS('password3', password_size_in_bits)

    # 进行赋值：position <--> data
    password0_address = 0x8E72E40
    initial_state.memory.store(password0_address, password0)
    initial_state.memory.store(password0_address + 0x8,  password1)
    initial_state.memory.store(password0_address + 0x10, password2)
    initial_state.memory.store(password0_address + 0x18, password3) 

    simulation = project.factory.simgr(initial_state)

    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Good Job.' in stdout_output)

    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Try again.' in stdout_output)

    sucess_addr = 0x0804868D
    simulation.explore(find=sucess_addr, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        solution0 = solution_state.solver.eval(password0,cast_to=bytes)
        solution1 = solution_state.solver.eval(password1,cast_to=bytes)
        solution2 = solution_state.solver.eval(password2,cast_to=bytes)
        solution3 = solution_state.solver.eval(password3,cast_to=bytes)

        solution = solution0 + b" " + solution1 + b" " + solution2 + b" " + solution3
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```

## angr_006
源码如下
```cpp
int main()
{
  char v3; // al
  int i; // [esp+Ch] [ebp-Ch]

  buffer0 = (char *)malloc(9u);
  buffer1 = (char *)malloc(9u);
  memset(buffer0, 0, 9u);
  memset(buffer1, 0, 9u);
  printf("Enter the password: ");
  __isoc99_scanf("%8s %8s", buffer0, buffer1);
  for ( i = 0; i <= 7; ++i )
  {
    v3 = complex_function(buffer0[i], i);
    buffer0[i] = v3;
    buffer1[i] = complex_function(buffer1[i], i + 32);
  }
  if ( !strncmp(buffer0, "JYMLUKNI", 8u) && !strncmp(buffer1, "GJYEPGQQ", 8u) )
    puts("Good Job.");
  else
    puts("Try again.");
  free(buffer0);
  free(buffer1);
  return 0;
}
```
和上一题不同，现在输入的变量是输入到堆上申请的空间中。
解决方法是申请一个虚假地址，具体看注释，感觉当时写的注释还是比较好懂。
```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/06_angr_symbolic_dynamic_memory'
    project = angr.Project(path_to_binary)

    start_address = 0x080486B3
    initial_state = project.factory.blank_state(addr=start_address)

    # scanf("%8s %8s").
    # 和上一题不同，本题输入的变量在堆上，也就是说你不知道它的具体确定地址
    # 1. 那么就假定它的确定地址，首先要明确肯定知道这个引用这个变量的变量地址，如本题第一个是使用 buffer0 这个变量
    #  buffer0 = (char *)malloc(9u); scanf("%8s", buffer0); if (!strncmp(buffer0, "JYMLUKNI", 8u)) ..
    # 2. buffer0 变量的地址是知道的，所以就伪造 buffer0 指向一个虚假地址 fake_addr，然后 fake_addr 再和我们定义的 data 进行绑定，最后运行后得到 data 
    password_size_in_bits = 64
    password0 = claripy.BVS('password0', password_size_in_bits)
    password1 = claripy.BVS('password1', password_size_in_bits)

    # 直接使用虚假地址
    # Before: buffer0 --> malloc_addr --> data
    # Nownow: buffer0 --> fake_addr --> our_data
    fake_addr0 = 0xffffc93c 
    fake_addr1 = 0xffffc94c
    buffer0_addr = 0x09B810A8
    buffer1_addr = 0x09B810B0

    # 开始赋值
    # Note: by default, Angr stores integers in memory with big-endianness. 
    # address <--> data
    # endness=project.arch.memory_endness: 默认是大端，所以 x86 因为是小端应该要有这句 
    initial_state.memory.store(buffer0_addr, fake_addr0, endness=project.arch.memory_endness)
    initial_state.memory.store(buffer1_addr, fake_addr1, endness=project.arch.memory_endness)
    initial_state.memory.store(fake_addr0, password0)
    initial_state.memory.store(fake_addr1, password1)

    simulation = project.factory.simgr(initial_state)

    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Good Job.' in stdout_output)

    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Try again.' in stdout_output)

    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        solution0 = solution_state.solver.eval(password0, cast_to=bytes)
        solution1 = solution_state.solver.eval(password1, cast_to=bytes)
        solution = solution0 + b" " + solution1
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```
