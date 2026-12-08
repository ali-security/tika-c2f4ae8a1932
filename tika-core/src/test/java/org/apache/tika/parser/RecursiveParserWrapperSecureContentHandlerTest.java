/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tika.parser;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.tika.detect.Detector;
import org.apache.tika.exception.TikaException;
import org.apache.tika.extractor.EmbeddedDocumentExtractor;
import org.apache.tika.extractor.ParsingEmbeddedDocumentExtractor;
import org.apache.tika.io.ProxyInputStream;
import org.apache.tika.metadata.Metadata;
import org.apache.tika.mime.MediaType;
import org.apache.tika.sax.BasicContentHandlerFactory;
import org.apache.tika.sax.XHTMLContentHandler;
import org.junit.Test;
import org.xml.sax.ContentHandler;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Tests that the {@link RecursiveParserWrapper} applies the zip bomb
 * detection of the {@link org.apache.tika.sax.SecureContentHandler} to the
 * combined output of the container document and all of its embedded
 * documents (CVE-2019-10088).
 * <p>
 * The documents are synthetic: a "container" is a tiny spec
 * (<code>depth fanout entrySize</code>) that expands to <code>fanout</code>
 * embedded documents, which are nested containers when <code>depth</code>
 * is greater than one and text documents of <code>entrySize</code>
 * characters otherwise. This mimics the expansion of a (nested) zip bomb
 * without needing the zip parser from tika-parsers.
 */
public class RecursiveParserWrapperSecureContentHandlerTest {

    private static final MediaType CONTAINER = MediaType.application("x-tika-test-bomb");

    private static final MediaType TEXT = MediaType.text("x-tika-test-bomb-entry");

    private static final String CONTAINER_TRAILER = "container trailer";

    private static final String ZIP_BOMB_MESSAGE = "Suspected zip bomb";

    @Test
    public void testZipBombAcrossEmbeddedDocuments() throws Exception {
        //twenty entries of 100k characters each produced from a few bytes:
        //no single entry exceeds the 1M characters output threshold,
        //but together they are a zip bomb
        int fanout = 20;
        int entrySize = 100000;
        TestParsers parsers = new TestParsers();
        RecursiveParserWrapper wrapper = newWrapper(parsers, true);

        Exception e = parseExpectingFailure(wrapper, container(1, fanout, entrySize, 0));

        assertZipBomb(e);
        //the parse was aborted at the first suspected zip bomb...
        assertTrue("entries parsed: " + parsers.textInvocations.get(),
                parsers.textInvocations.get() < fanout);
        //...and the output stored in memory was bounded
        assertBounded(wrapper.getMetadata(), (long) fanout * entrySize);
    }

    @Test
    public void testNestedZipBombAcrossEmbeddedDocuments() throws Exception {
        //a 42.zip style bomb: the zip bomb is detected at nesting depth 3
        //and must not be swallowed by the containers in between
        int depth = 3;
        int fanout = 4;
        int entrySize = 100000;
        int leaves = 64; // fanout ^ depth
        TestParsers parsers = new TestParsers();
        RecursiveParserWrapper wrapper = newWrapper(parsers, true);

        Exception e = parseExpectingFailure(wrapper, container(depth, fanout, entrySize, 0));

        assertZipBomb(e);
        assertTrue("entries parsed: " + parsers.textInvocations.get(),
                parsers.textInvocations.get() < leaves);
        assertBounded(wrapper.getMetadata(), (long) leaves * entrySize);
    }

    @Test
    public void testZipBombNotCaughtAsEmbeddedException() throws Exception {
        //the zip bomb must not be recorded as an embedded exception
        //and then ignored, whatever the depth of the embedded document
        for (int depth = 1; depth <= 4; depth++) {
            TestParsers parsers = new TestParsers();
            RecursiveParserWrapper wrapper = newWrapper(parsers, true);
            Exception e = parseExpectingFailure(wrapper, container(depth, 2, 2000000, 0));
            assertZipBomb(e);
            assertEquals("depth " + depth, 1, parsers.textInvocations.get());
            for (Metadata m : wrapper.getMetadata()) {
                String trace = m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION);
                assertFalse("depth " + depth + ": " + trace,
                        trace != null && trace.contains(ZIP_BOMB_MESSAGE));
            }
        }
    }

    @Test
    public void testZipBombWithoutCatchingEmbeddedExceptions() throws Exception {
        TestParsers parsers = new TestParsers();
        RecursiveParserWrapper wrapper = newWrapper(parsers, false);

        Exception e = parseExpectingFailure(wrapper, container(2, 5, 100000, 0));

        assertZipBomb(e);
        assertBounded(wrapper.getMetadata(), 25L * 100000);
    }

    @Test
    public void testNoZipBombWhenContainerIsLargeEnough() throws Exception {
        //the same output as in testZipBombAcrossEmbeddedDocuments, but the
        //container is large enough to justify it: no false positive
        int fanout = 20;
        int entrySize = 100000;
        TestParsers parsers = new TestParsers();
        RecursiveParserWrapper wrapper = newWrapper(parsers, true);

        wrapper.parse(new ByteArrayInputStream(container(1, fanout, entrySize, 100000)),
                new DefaultHandler(), containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        assertEquals(fanout + 1, list.size());
        assertEquals(fanout, parsers.textInvocations.get());
        for (int i = 1; i < list.size(); i++) {
            assertNoEmbeddedException(list.get(i));
            assertEquals(entrySize,
                    list.get(i).get(RecursiveParserWrapper.TIKA_CONTENT).trim().length());
        }
    }

    @Test
    public void testElementNestingNotCarriedAcrossEmbeddedDocuments() throws Exception {
        //the XML element and package entry nesting levels are checked
        //within each document, not across the embedded documents
        int depth = 40;
        TestParsers parsers = new TestParsers();
        RecursiveParserWrapper wrapper = newWrapper(parsers, true);

        wrapper.parse(new ByteArrayInputStream(container(depth, 1, 10, 0)),
                new DefaultHandler(), containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        assertEquals(depth + 1, list.size());
        assertEquals(1, parsers.textInvocations.get());
        for (Metadata m : list) {
            assertNoEmbeddedException(m);
        }
    }

    @Test
    public void testContentHandlersRestoredAfterEmbeddedDocuments() throws Exception {
        TestParsers parsers = new TestParsers();
        RecursiveParserWrapper wrapper = newWrapper(parsers, true);

        wrapper.parse(new ByteArrayInputStream(container(2, 2, 10, 0)),
                new DefaultHandler(), containerMetadata(), new ParseContext());

        List<Metadata> list = wrapper.getMetadata();
        assertEquals(7, list.size());
        Set<String> containers = new HashSet<String>();
        int texts = 0;
        for (Metadata m : list) {
            assertNoEmbeddedException(m);
            String content = m.get(RecursiveParserWrapper.TIKA_CONTENT);
            assertNotNull(content);
            if (TEXT.toString().equals(m.get(Metadata.CONTENT_TYPE))) {
                texts++;
                assertEquals("aaaaaaaaaa", content.trim());
            } else {
                //the content of a container emitted after its embedded
                //documents goes to the container, not to the last embedded document
                assertTrue(content, content.contains(CONTAINER_TRAILER));
                assertFalse(content, content.contains("aaaaaaaaaa"));
                containers.add(m.get(RecursiveParserWrapper.EMBEDDED_RESOURCE_PATH));
            }
        }
        assertEquals(4, texts);
        assertEquals(new HashSet<String>(Arrays.asList(null, "/entry-0", "/entry-1")),
                containers);
    }

    @Test
    public void testStreamNotClosed() throws Exception {
        //TIKA-2974
        TestParsers parsers = new TestParsers();
        RecursiveParserWrapper wrapper = newWrapper(parsers, true);
        CloseCountingInputStream stream =
                new CloseCountingInputStream(new ByteArrayInputStream(container(2, 2, 10, 0)));
        try {
            wrapper.parse(stream, new DefaultHandler(), containerMetadata(), new ParseContext());
            assertEquals(0, stream.counter);
            assertEquals(7, wrapper.getMetadata().size());
        } finally {
            stream.close();
        }
    }

    private static RecursiveParserWrapper newWrapper(TestParsers parsers,
                                                     boolean catchEmbeddedExceptions) {
        return new RecursiveParserWrapper(
                new AutoDetectParser(new TestDetector(), parsers.container, parsers.text),
                new BasicContentHandlerFactory(BasicContentHandlerFactory.HANDLER_TYPE.TEXT, -1),
                catchEmbeddedExceptions);
    }

    private static Metadata containerMetadata() {
        Metadata metadata = new Metadata();
        metadata.set(Metadata.RESOURCE_NAME_KEY, "bomb.container");
        return metadata;
    }

    private static Exception parseExpectingFailure(RecursiveParserWrapper wrapper, byte[] container)
            throws IOException {
        try {
            wrapper.parse(new ByteArrayInputStream(container),
                    new DefaultHandler(), containerMetadata(), new ParseContext());
        } catch (SAXException e) {
            return e;
        } catch (TikaException e) {
            return e;
        }
        fail("zip bomb was not detected");
        return null;
    }

    private static void assertZipBomb(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t.getMessage() != null && t.getMessage().contains(ZIP_BOMB_MESSAGE)) {
                return;
            }
        }
        throw new AssertionError("not a zip bomb exception: " + e);
    }

    private static void assertBounded(List<Metadata> list, long bombOutput) {
        long total = 0;
        for (Metadata m : list) {
            String content = m.get(RecursiveParserWrapper.TIKA_CONTENT);
            if (content != null) {
                total += content.length();
            }
        }
        //the default output threshold of the SecureContentHandler is
        //1M characters; allow for one buffer of characters on top of it
        assertTrue("stored characters: " + total, total < 1000000 + 8192);
        assertTrue(total < bombOutput);
    }

    private static void assertNoEmbeddedException(Metadata m) {
        String trace = m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION);
        assertTrue(trace, trace == null);
    }

    /**
     * @param depth nesting depth of the containers
     * @param fanout number of embedded documents per container
     * @param entrySize number of characters of each embedded text document
     * @param padding number of bytes added to the container
     * @return the bytes of the container
     */
    private static byte[] container(int depth, int fanout, int entrySize, int padding) {
        byte[] spec = (depth + " " + fanout + " " + entrySize + "\n").getBytes(US_ASCII);
        byte[] bytes = Arrays.copyOf(spec, spec.length + padding);
        Arrays.fill(bytes, spec.length, bytes.length, (byte) ' ');
        return bytes;
    }

    private static class TestParsers {
        private final AtomicInteger textInvocations = new AtomicInteger();
        private final Parser container = new ContainerParser();
        private final Parser text = new TextParser(textInvocations);
    }

    private static class TestDetector implements Detector {
        private static final long serialVersionUID = 1L;

        @Override
        public MediaType detect(InputStream input, Metadata metadata) {
            String name = metadata.get(Metadata.RESOURCE_NAME_KEY);
            if (name != null && name.endsWith(".txt")) {
                return TEXT;
            }
            return CONTAINER;
        }
    }

    /**
     * Expands the container spec to its embedded documents, like a
     * package parser expanding the entries of a zip file.
     */
    private static class ContainerParser extends AbstractParser {
        private static final long serialVersionUID = 1L;

        @Override
        public Set<MediaType> getSupportedTypes(ParseContext context) {
            return Collections.singleton(CONTAINER);
        }

        @Override
        public void parse(InputStream stream, ContentHandler handler,
                          Metadata metadata, ParseContext context)
                throws IOException, SAXException, TikaException {
            String[] spec = readSpec(stream);
            int depth = Integer.parseInt(spec[0]);
            int fanout = Integer.parseInt(spec[1]);
            int entrySize = Integer.parseInt(spec[2]);

            EmbeddedDocumentExtractor extractor = context.get(EmbeddedDocumentExtractor.class);
            if (extractor == null) {
                extractor = new ParsingEmbeddedDocumentExtractor(context);
            }
            XHTMLContentHandler xhtml = new XHTMLContentHandler(handler, metadata);
            xhtml.startDocument();
            for (int i = 0; i < fanout; i++) {
                Metadata entryMetadata = new Metadata();
                InputStream entry;
                if (depth > 1) {
                    entryMetadata.set(Metadata.RESOURCE_NAME_KEY, "entry-" + i);
                    entry = new ByteArrayInputStream(container(depth - 1, fanout, entrySize, 0));
                } else {
                    entryMetadata.set(Metadata.RESOURCE_NAME_KEY, "entry-" + i + ".txt");
                    entry = new RepeatingInputStream(entrySize);
                }
                if (extractor.shouldParseEmbedded(entryMetadata)) {
                    extractor.parseEmbedded(entry, xhtml, entryMetadata, true);
                }
            }
            xhtml.element("p", CONTAINER_TRAILER);
            xhtml.endDocument();
        }

        private static String[] readSpec(InputStream stream) throws IOException {
            //read the whole container, like a package parser would
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = stream.read(buffer)) != -1) {
                bytes.write(buffer, 0, n);
            }
            String s = new String(bytes.toByteArray(), US_ASCII);
            return s.substring(0, s.indexOf('\n')).split(" ");
        }
    }

    /**
     * Writes out the characters of the (decompressed) embedded document.
     */
    private static class TextParser extends AbstractParser {
        private static final long serialVersionUID = 1L;

        private final AtomicInteger invocations;

        private TextParser(AtomicInteger invocations) {
            this.invocations = invocations;
        }

        @Override
        public Set<MediaType> getSupportedTypes(ParseContext context) {
            return Collections.singleton(TEXT);
        }

        @Override
        public void parse(InputStream stream, ContentHandler handler,
                          Metadata metadata, ParseContext context)
                throws IOException, SAXException, TikaException {
            invocations.incrementAndGet();
            XHTMLContentHandler xhtml = new XHTMLContentHandler(handler, metadata);
            xhtml.startDocument();
            xhtml.startElement("p");
            byte[] buffer = new byte[4096];
            char[] chars = new char[buffer.length];
            int n;
            while ((n = stream.read(buffer)) != -1) {
                for (int i = 0; i < n; i++) {
                    chars[i] = (char) buffer[i];
                }
                xhtml.characters(chars, 0, n);
            }
            xhtml.endElement("p");
            xhtml.endDocument();
        }
    }

    /**
     * Stream of the given number of 'a' bytes, like the decompressed
     * entry of a zip bomb.
     */
    private static class RepeatingInputStream extends InputStream {
        private long remaining;

        private RepeatingInputStream(long length) {
            this.remaining = length;
        }

        @Override
        public int read() {
            if (remaining <= 0) {
                return -1;
            }
            remaining--;
            return 'a';
        }

        @Override
        public int read(byte[] b, int off, int len) {
            if (len == 0) {
                return 0;
            }
            if (remaining <= 0) {
                return -1;
            }
            int n = (int) Math.min(len, remaining);
            Arrays.fill(b, off, off + n, (byte) 'a');
            remaining -= n;
            return n;
        }
    }

    private static class CloseCountingInputStream extends ProxyInputStream {
        int counter = 0;

        public CloseCountingInputStream(InputStream in) {
            super(in);
        }

        @Override
        public void close() throws IOException {
            in.close();
            counter++;
        }
    }
}
