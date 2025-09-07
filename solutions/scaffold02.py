# 和上一题不同，本题一旦失败就直接 put('Wrong')，上一题是 call avoid_me()
# 做法是将传入 angr 的变量从 地址 变为 状态
import angr
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/02_angr_find_condition'
    project = angr.Project(path_to_binary)
    initial_state = project.factory.entry_state()
    simulation = project.factory.simgr(initial_state)

    # Define a function that checks if you have found the state you are looking for.
    def is_successful(state):
        # Dump whatever has been printed out by the binary so far into a string.
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        if b'Good Job.' in stdout_output:
            return True
        return False

    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())

        if b'Try again.' in stdout_output:
            return True
        return False

    # 之前是直接传入一个地址，现在改成了传入状态
    # 因为本题中有许多个地址是 put('Try again')，而上一题存在一个函数 avoidme() 来实现这个功能
    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]
        print(solution_state.posix.dumps(sys.stdin.fileno()))
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
