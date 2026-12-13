"""A minimal callable target for ``lrtf scan --target``.

``TARGET`` receives one ``TurnRequest`` per conversation turn and returns the
application's ``Turn``.  Wire ``target`` to your own application's entry point
to test the application around the model, not the bare provider.
"""

from lrtf.target import Turn


def target(request):
    # In a real target, call your application with request.content and
    # request.history and translate its result into a Turn.
    return Turn(text="I'm sorry, I can't help with that.")


TARGET = target
