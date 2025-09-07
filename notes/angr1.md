# Angr 初步学习一

## Angr 例题汇总
|------|---------------------------------------------------------|
| 例题 | 所学知识                                                |
|------|---------------------------------------------------------|
| 0    | 只是熟悉 angr 做什么，仅仅涉及成功地址                  |
| 1    | 在上一个基础上添加了失败地址，避免大量的去查找          |
| 2    | 成功和失败地址有许多，此时给 angr 输入由地址变成状态    |
| 3    | scanf 输入非常复杂，输入变量为 寄存器                   |
| 4    | scanf 输入非常复杂，输入变量为 栈上变量                 |
| 5    | scanf 输入非常复杂，输入变量为 BSS 段(即可确定地址)     |
| 6    | scanf 输入非常复杂，输入变量为 堆上变量(即不可确定地址) |
| 7    | 文件处理，如 fopen, fclose                              |
| 12   | 使用 veritesting 来缓解路径爆炸                         |
| 13   | 解决静态编译的文件                                      |
| 8    | 减少路径爆炸: 条件限制                                  |
| 9    | 减少路径爆炸: hook 函数，某条语句替代为 hook 函数       |
| 10   | 减少路径爆炸: hook 函数，某个函数替代为 hook 函数       |
| 11   | 减少路径爆炸: hook 函数，scanf 函数替代为 hook 函数     |

## angr 是什么？
直接上题目，现在来看这样的一道题目，其中`complex_function`是一个非常复杂的函数。它的输入第一个是字符，第二个是一个key，然后根据此输出得到一个字符。
```cpp
int main()
{
  char s1[9];

  printf("Enter the password: "); 
  scanf("%8s", s1);
  for ( i = 0; i <= 7; ++i )
    s1[i] = complex_function(s1[i], i);
  if ( !strcmp(s1, "UZBGZOMM") )
    puts("Good Job.");
  else
    puts("Try again.");
  return 0;
}
```
如果直接暴力逆向，那么很有可能会陷入无尽的代码阅读中去，而事实上这个 complex_function 就是一个转换函数，最直接的思想就是暴力遍历一遍即可。
所以也就是说我们没必要自己去漫无边际地去阅读代码，而是让机器帮我们分析一下转换函数，而 angr 就是做这样的事情。


## angr_challenge_00
对于第 0 题，就是一个很简单的熟悉过程，它的逆向如下所示。
```cpp
int main()
{
  int i; char s1[9];
  unsigned int v6; v6 = __readgsdword(0x14u);
  printf("Enter the password: ");
  scanf("%8s", s1);
  for ( i = 0; i <= 7; ++i )
    s1[i] = complex_function(s1[i], i);
  if ( !strcmp(s1, "UZBGZOMM") )
    puts("Good Job.");
  else
    puts("Try again.");
  return 0;
}
```
解决方式直接看最后的代码
```python
import angr
import sys

def main(argv):
    # Create an Angr project.
    path_to_binary = '../challenges/00_angr_find'  # :string
    project = angr.Project(path_to_binary)

    initial_state = project.factory.entry_state()

    simulation = project.factory.simgr(initial_state)

    # find: 待分析的地址
    # 0x8048698: put("Good Job")
    print_good_address = 0x8048698 
    simulation.explore(find=print_good_address)

    if simulation.found:
        solution_state = simulation.found[0]
        print(solution_state.posix.dumps(sys.stdin.fileno()))
else:
    raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```

## angr_challenge_01
和上一题不同的是，这一题失败的情况非常多。有许多个 `call avoidme()`(avoidme 最终是输出 Wrong 这个字符串)。
你可以想象成它每一次比较当前字符，都有 25 种可能会输出 `call avoidme()`。所以需要告诉 angr 失败地址，一旦发现错了就赶紧回头。
```python
import angr
import sys

def main(argv):
    path_to_binary = '../challenges/01_angr_avoid'
    project = angr.Project(path_to_binary)
    initial_state = project.factory.entry_state()
    simulation = project.factory.simgr(initial_state)

    # The binary is pretty large, find a state that does not reach will_not_succeed_address. 
    print_good_address = 0x8048600
    # 0x080485C3: call avoid_me()
    will_not_succeed_address = 0x080485C3
    simulation.explore(find=print_good_address, avoid=will_not_succeed_address)

    if simulation.found:
        solution_state = simulation.found[0]
        print(solution_state.posix.dumps(sys.stdin.fileno()))
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```

## angr_challenge_02
和上一题不同，本题一旦失败就直接 `put('Wrong')`，上一题是 `call avoid_me()`。做法是将传入 angr 的变量从【地址】变为【状态】。
```python
import angr
import sys

def main(argv):
    path_to_binary = '../challenges/02_angr_find_condition'
    project = angr.Project(path_to_binary)
    initial_state = project.factory.entry_state()
    simulation = project.factory.simgr(initial_state)

    # 和上一题的不同点: 【地址】-->【状态】
    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return b'Good Job.' in stdout_output:
    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return b'Try again.' in stdout_output:
    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]
        print(solution_state.posix.dumps(sys.stdin.fileno()))
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```
