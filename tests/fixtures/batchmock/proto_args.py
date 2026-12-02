def proto_args(parser, parents):
    batchmock_parser = parser.add_parser("batchmock", help="offline batch-credential acceptance mock", parents=parents)
    batchmock_parser.add_argument("-d", "--domain", dest="domain", default=None, help="mock domain")
    batchmock_parser.add_argument("--port", type=int, default=59999, help="mock port")
    return batchmock_parser
