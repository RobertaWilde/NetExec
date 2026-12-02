class database:
    def __init__(self, engine):
        self.engine = engine

    @staticmethod
    def db_schema(db_engine):
        with db_engine.connect():
            pass
