from .base import Method

class Plain(Method):
    group = "baseline"
    whole = True

class Renamed(Plain):
    group = "name"

    def real_name(self, name, a):
        return self.spell(name)

def mixed_case(name):
    return ''.join(c.upper() if k % 2 else c for k, c in enumerate(name.lower()))

def trailing_dot(name):
    return name + '.'

METHODS = [
    Plain("plain", "sends the ClientHello unchanged in one send"),
    Plain("plain-white", "sends an unchanged ClientHello for WHITELISTED_DOMAIN, to see whether that name passes here", where="test", white=True),
    Renamed("name-case", "writes the name in the SNI in mixed case (nAmE.cOm)", where="test", spell=mixed_case),
    Renamed("name-dot", "adds a trailing dot to the name in the SNI (name.com.)", where="test", spell=trailing_dot),
]
