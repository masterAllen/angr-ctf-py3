# Angr 初步学习三

## angr_007
源代码如下，这道题是关于文件处理的。流程就是输入变量到 buffer 中，然后将 buffer 内容读入到 `MEICHDQF.txt` 中。
```cpp
int __noreturn main(int argc, const char **argv, const char **envp)
{
  int i; // [esp+Ch] [ebp-Ch]

  memset(buffer, 0, 0x40u);
  printf("Enter the password: ");
  __isoc99_scanf("%64s", buffer);
  ignore_me((int)buffer, 0x40u);
  memset(buffer, 0, 0x40u);
  fp = fopen("MEICHDQF.txt", "rb");
  fread(buffer, 1u, 0x40u, fp);
  fclose(fp);
  unlink("MEICHDQF.txt");
  for ( i = 0; i <= 7; ++i )
    *(_BYTE *)(i + 0x804A0A0) = complex_function(*(char *)(i + 0x804A0A0), i);
  if ( strncmp(buffer, "RPFAHPXW", 9u) )
  {
    puts("Try again.");
    exit(1);
  }
  puts("Good Job.");
  exit(0);
}
```
这里给出一些汇编代码
```
.text:080488C7                 add     esp, 10h
.text:080488CA                 sub     esp, 8
.text:080488CD                 push    offset buffer
.text:080488D2                 push    offset a64s     ; "%64s"
.text:080488D7                 call    ___isoc99_scanf
.text:080488DC                 add     esp, 10h
.text:080488DF                 sub     esp, 8
.text:080488E2                 push    40h             ; n
.text:080488E4                 push    offset buffer   ; int
.text:080488E9                 call    ignore_me
.text:080488EE                 add     esp, 10h
.text:080488F1                 sub     esp, 4
.text:080488F4                 push    40h             ; n
.text:080488F6                 push    0               ; c
.text:080488F8                 push    offset buffer   ; s
.text:080488FD                 call    _memset
```
其实当然可以用之前的方法，即从 for 循环那里开始分析，同时将 buffer 和制定的某个值进行绑定即可。
但是这里我们要学会利用 angr 处理文件，实际上太简单了，就是直接调用方法往文件系统里添加这个文件就行了。
```python
import angr
import claripy
import sys

def main(argv):
    path_to_binary = '../challenges/07_angr_symbolic_file'
    project = angr.Project(path_to_binary)

    start_address = 0x080488EE
    initial_state = project.factory.blank_state(addr=start_address)

    filename = 'MEICHDQF.txt'
    filesize = 0x40 # 64bit

    # 和文件绑定
    password = claripy.BVS('password', filesize)
    password_file = angr.storage.SimFile(filename, content=password, size=filesize)
    initial_state.fs.insert(filename, password_file)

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
        solution = solution_state.solver.eval(password, cast_to=bytes)
        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
```
