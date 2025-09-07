# 和上一题不同的是，这一题失败的情况非常多。有许多个 `call avoidme()`(avoidme 最终是输出 Wrong 这个字符串)。
# 你可以想象成它每一次比较当前字符，都有 25 种可能会输出 `call avoidme()`
# 所以需要添加一个 avoidme 地址，一旦发现到这了就赶紧回头
import angr
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/01_angr_avoid'
    project = angr.Project(path_to_binary)
    initial_state = project.factory.entry_state()
    simulation = project.factory.simgr(initial_state)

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
