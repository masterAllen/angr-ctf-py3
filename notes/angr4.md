# Angr 初步学习四

## angr_008
来看一下源码
```cpp
int __cdecl main(int argc, const char **argv, const char **envp)
{
  signed int i; // [esp+Ch] [ebp-Ch]

  str_804A040 = "WOZOOZYHBGGPMALO";
  memset(&buffer, 0, 0x11u);
  printf("Enter the password: ");
  __isoc99_scanf("%16s", &buffer);
  for ( i = 0; i <= 15; ++i )
    *(_BYTE *)(i + buffer) = complex_function(*(char *)(i + buffer), 15 - i);
  if ( check_equals_WOZOOZYHBGGPMALO((int)&buffer, 0x10u) )
    puts("Good Job.");
  else
    puts("Try again.");
  return 0;
}

bool check_equals_WOZOOZYHBGGPMALO(int a1, unsigned int a2)
{
  int v3; // [esp+8h] [ebp-8h]
  unsigned int i; // [esp+Ch] [ebp-4h]

  v3 = 0;
  for ( i = 0; a2 > i; ++i )
  {
    if ( *(_BYTE *)(i + a1) == *(_BYTE *)(i + 0x804A040) )
      ++v3;
  }
  return v3 == a2;
}
```
这道题目是有关避免路径爆炸的。所谓符号执行就是把程序中的变量符号化去模拟程序运行，搜集路径约束条件并使用约束求解器对其进行求解后得到结果。
当一个程序存在循环结构时，即使逻辑十分简单也可能会产生规模十分巨大的执行路径。
当程序中存在循环结构展开时，可能会导致程序分支路径数呈指数级增长，即路径爆炸问题。
所以如果有许多循环，符号执行的效率会下降非常明显，之前的题目也有循环，但是我们不可避免。
这道题的最后比对用了循环，之前都是直接 input == 'aaaaa' 这样，而这道题用来 for 循环，所以我们要改善这一点。
```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/08_angr_constraints'
    project = angr.Project(path_to_binary)

    # Angr 是可以处理 scanf("%16s") 这种形式的，最初的几道题都是这样的形式
    # Angr 所不能处理的是类似于 scanf("%8s %8s") 这样的形式
    initial_state = project.factory.entry_state()
    simulation = project.factory.simgr(initial_state)

    address_to_check_constraint = 0x08048684
    simulation.explore(find=address_to_check_constraint)

    if simulation.found:
        solution_state = simulation.found[0]

        # 条件限制，即某一个地址要等于某一个值
        constrained_parameter_bitvector = solution_state.memory.load( 0x0804A050, 16 )
        constrained_parameter_desired_value = 'WOZOOZYHBGGPMALO' # :string
        constraint_expression = (constrained_parameter_bitvector == constrained_parameter_desired_value)

        # 把这个条件加到 solution 中
        solution_state.solver.add( constraint_expression )
        print(solution_state.posix.dumps(sys.stdin.fileno()))
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```

## angr_009
这道题和第八题一样，首先看源码
```cpp
int main(int argc, const char **argv, const char **envp)
{
  _BOOL4 v3; // eax
  signed int i; // [esp+8h] [ebp-10h]
  signed int j; // [esp+Ch] [ebp-Ch]

  qmemcpy(password, "JZYRTLOHOMSVBMSG", 16);
  memset(buffer, 0, 0x11u);
  printf("Enter the password: ");
  __isoc99_scanf("%16s", buffer);
  for ( i = 0; i <= 15; ++i )
    *(_BYTE *)(i + buffer) = complex_function(*(char *)(i + buffer), 18 - i);
  equals = check_equals_JZYRTLOHOMSVBMSG((int)buffer, 0x10u);
  for ( j = 0; j <= 15; ++j )
    *(_BYTE *)(j + password) = complex_function(*(char *)(j + password), j + 9);
  __isoc99_scanf("%16s", buffer);
  v3 = equals && !strncmp(buffer, password, 0x10u);
  equals = v3;
  if ( v3 )
    puts("Good Job.");
  else
    puts("Try again.");
  return 0;
}
```
一样的，不过这里我们使用 hook 这个机制来做题，上一题是用的条件限制。
简单来说，hook 就是让 angr 执行到某个位置时不去执行那个位置的代码，而是执行我们给定的代码。
具体看解答，注释应该比较清楚
```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/09_angr_hooks'
    project = angr.Project(path_to_binary)

    initial_state = project.factory.entry_state()

    # 源程序执行 call check_equals_JZYRTLOHOMSVBMSG
    # 此时使用 hook 让 angr 将这条语句替换成我们下面写的函数
    check_equals_called_address = 0x080486CE
    instruction_to_skip_length = 5

    # 这是必须要有的句子，下面必须接上我们定义的函数
    @project.hook(check_equals_called_address, length=instruction_to_skip_length)
    def skip_check_equals_(state):
        buffer_address = 0x0804A054 # buffer_address
        buffer_length = 16
        user_input_string = state.memory.load( buffer_address, buffer_length )

        check_against_string = 'JZYRTLOHOMSVBMSG'

        # 使用了 eax 作为返回值，所以要赋值
        # 使用 claripy.If(expression, value0, value1) 作为返回值
        # 这条语句相当于if expression then value0 else value1
        # 赋给 state.regs.eax，相当于是使用了 eax 作为返回值
        register_size = 32
        state.regs.eax = claripy.If(
            user_input_string == check_against_string, 
            claripy.BVV(1, register_size), 
            claripy.BVV(0, register_size)
        )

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
        solution = solution_state.posix.dumps(0)
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```

## angr_010
这道题和上一题很像，但是有特别多的分支调用 `call check_equal` 这条语句。所以不能像上一题一样让 angr 给出一条语句的地址来实现 hook 函数替代。
所以这一次我们直接让 check_equal 这个函数来被替代为我们自己定义的函数，直接看代码。
```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/10_angr_simprocedures'
    project = angr.Project(path_to_binary)
    initial_state = project.factory.entry_state()

    ########################### 替代样式 #############################################
    #
    # int add_if_positive(int a, int b) {
    #   if (a >= 0 && b >= 0) return a + b;
    #   else return 0;
    # }
    #
    # class ReplacementAddIfPositive(angr.SimProcedure):
    #   def run(self, a, b):
    #     if a >= 0 and b >=0:
    #       return a + b
    #     else:
    #       return 0
    #
    ####################################################################################
    class ReplacementCheckEquals(angr.SimProcedure):
        def run(self, to_check_addr, to_check_len):
            user_input_buffer_address = to_check_addr 
            user_input_buffer_length = to_check_len

            user_input_string = self.state.memory.load(
                user_input_buffer_address,
                user_input_buffer_length
            )
            check_against_string = 'CXGJBOIZFVTXMYGN'
  
            is_equal = (user_input_string == check_against_string)
            return claripy.If(is_equal, claripy.BVV(1, 32), claripy.BVV(0, 32))

    # 给定函数名，进行 hook 绑定
    check_equals_symbol = 'check_equals_CXGJBOIZFVTXMYGN'
    project.hook_symbol(check_equals_symbol, ReplacementCheckEquals())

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
        solution = solution_state.posix.dumps(0)
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```

## angr_011
和上一题类似，不过这一次我们 hook 的对象是 scanf 函数，之前我们也做了题目，发现 scanf 多输入的话会很烦，这次使用 hook 会简单许多。

```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/11_angr_sim_scanf'
    project = angr.Project(path_to_binary)

    initial_state = project.factory.entry_state()

    class ReplacementScanf(angr.SimProcedure):
        # scanf("%u %u", s1, s2)
        def run(self, format_string, scanf0_address, scanf1_address):
            scanf0 = claripy.BVS('scanf0', 32)
            scanf1 = claripy.BVS('scanf1', 32)

            # 将这两个变量和它们对应地址进行绑定
            self.state.memory.store(scanf0_address, scanf0, endness=project.arch.memory_endness)
            self.state.memory.store(scanf1_address, scanf1, endness=project.arch.memory_endness)

            # 增加一个全局变量，用来最后追踪这两个变量
            self.state.globals['solution0'] = scanf0
            self.state.globals['solution1'] = scanf1

    scanf_symbol = '__isoc99_scanf'
    project.hook_symbol(scanf_symbol, ReplacementScanf())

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

        # Grab whatever you set aside in the globals dict.
        stored_solutions0 = solution_state.globals['solution0']
        stored_solutions1 = solution_state.globals['solution1']

        scanf0_solution = solution_state.solver.eval(stored_solutions0)
        scanf1_solution = solution_state.solver.eval(stored_solutions1)

        print(scanf0_solution, scanf1_solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
  main(sys.argv)
```
