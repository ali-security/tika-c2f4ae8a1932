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
package org.apache.tika.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicInteger;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.SAXParser;
import javax.xml.stream.XMLEventReader;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

import org.apache.tika.parser.ParseContext;
import org.apache.tika.sax.OfflineContentHandler;
import org.apache.tika.sax.ToTextContentHandler;
import org.junit.AfterClass;
import org.junit.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Class to test that XMLReaderUtils defends against xxe and billion laughs.
 * <p>
 * Different versions and different implementations vary. This is not a fully comprehensive set of tests.
 * <p>
 * Please add more.
 *
 * @see <a href="https://nvd.nist.gov/vuln/detail/CVE-2025-66516">CVE-2025-66516</a>
 * @see <a href="https://nvd.nist.gov/vuln/detail/CVE-2018-11761">CVE-2018-11761</a>
 * @see <a href="https://nvd.nist.gov/vuln/detail/CVE-2018-11796">CVE-2018-11796</a>
 */
public class XMLReaderUtilsTest {

    private static final Locale defaultLocale = Locale.getDefault();
    static {
        //tests on content of Exception msgs require specifying locale.
        //even this, though is not sufficient for the billion laughs tests ?!
        Locale.setDefault(Locale.US);
    }
    private static final String EXTERNAL_DTD_SIMPLE_FILE = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"tutorials.dtd\"><foo/>";
    private static final String EXTERNAL_DTD_SIMPLE_URL = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"http://127.234.172.38:7845/bar\"><foo/>";
    private static final String EXTERNAL_ENTITY =  "<!DOCTYPE foo [" + " <!ENTITY bar SYSTEM \"http://127.234.172.38:7845/bar\">" +
            " ]><foo>&bar;</foo>";
    private static final String EXTERNAL_LOCAL_DTD = "<!DOCTYPE foo [" +
            "<!ENTITY % local_dtd SYSTEM \"file:///usr/local/app/schema.dtd\">" +
            "%local_dtd;]><foo/>";

    private static final String BILLION_LAUGHS_CLASSICAL = "<?xml version=\"1.0\"?>\n" + "<!DOCTYPE lolz [\n" + " <!ENTITY lol \"lol\">\n" + " <!ELEMENT lolz (#PCDATA)>\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" + " <!ENTITY lol2 \"&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;\">\n" +
            " <!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">\n" +
            " <!ENTITY lol4 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;\">\n" +
            " <!ENTITY lol5 \"&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;\">\n" +
            " <!ENTITY lol6 \"&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;\">\n" +
            " <!ENTITY lol7 \"&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;\">\n" +
            " <!ENTITY lol8 \"&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;\">\n" +
            " <!ENTITY lol9 \"&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;\">\n" + "]>\n" + "<lolz>&lol9;</lolz>";

    private static String BILLION_LAUGHS_VARIANT;

    static {
        StringBuilder entity = new StringBuilder();
        for (int i = 0; i < 1000000; i++) {
            entity.append("a");
        }
        StringBuilder xml = new StringBuilder();
        xml.append("<?xml version=\"1.0\"?>\n" + "<!DOCTYPE kaboom [\n" + "  <!ENTITY a \"");
        xml.append(entity.toString());
        xml.append("\">]>" + "<kaboom>");
        for (int i = 0; i < 100000; i++) {
            xml.append("&a;");
        }
        xml.append("</kaboom>");
        BILLION_LAUGHS_VARIANT = xml.toString();
    }

    //CVE-2018-11761: three levels of nested entities cause 1 + 10 + 100 = 111 entity expansions.
    //That is far below the JDK's own secure-processing limit (64000), but above the
    //default entity expansion limit (20) that XMLReaderUtils applies to its parsers.
    private static final String NESTED_ENTITY_EXPANSION = "<?xml version=\"1.0\"?>\n" + "<!DOCTYPE lolz [\n" +
            " <!ENTITY lol \"lol\">\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" +
            " <!ENTITY lol2 \"&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;\">\n" + "]>\n" +
            "<lolz>&lol2;</lolz>";

    //1 + 10 = 11 entity expansions, below the default limit
    private static final String ENTITY_EXPANSION_BELOW_LIMIT = "<?xml version=\"1.0\"?>\n" + "<!DOCTYPE lolz [\n" +
            " <!ENTITY lol \"lol\">\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" + "]>\n" +
            "<lolz>&lol1;</lolz>";

    private static final int DEFAULT_MAX_ENTITY_EXPANSIONS = 20;

    private static final String[] EXTERNAL_ENTITY_XMLS = new String[]{ EXTERNAL_DTD_SIMPLE_FILE, EXTERNAL_DTD_SIMPLE_URL,
            EXTERNAL_ENTITY, EXTERNAL_LOCAL_DTD };

    private static final String[] BILLION_LAUGHS = new String[]{ BILLION_LAUGHS_CLASSICAL, BILLION_LAUGHS_VARIANT };

    private static final String SECRET = "TIKA-XXE-SECRET-6f1c2b";

    @AfterClass
    public static void tearDown() {
        Locale.setDefault(defaultLocale);
    }

    //make sure that the SAX parser + OfflineContentHandler actually defends against external entities
    @Test
    public void testSAX() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                XMLReaderUtils.getSAXParser().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)),
                        new OfflineContentHandler(new ToTextContentHandler()));
            } catch (ConnectException e) {
                fail("Parser tried to access resource: " + xml + " " + e);
            }
        }
    }

    @Test
    public void testDOM() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                XMLReaderUtils.getDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
            } catch (ConnectException e) {
                fail("Parser tried to access resource: " + xml + " " + e);
            }
        }
    }

    @Test
    public void testStax() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                XMLInputFactory xmlInputFactory = XMLReaderUtils.getXMLInputFactory();
                XMLEventReader reader = xmlInputFactory.createXMLEventReader(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
                StringBuilder sb = new StringBuilder();
                while (reader.hasNext()) {
                    sb.append(reader.next());
                }
                if (sb.toString().contains("Exception scanning External")) {
                    fail("tried to read external dtd");
                }
            } catch (XMLStreamException e) {
                fail("StreamException: " + xml + " " + e);
            } catch (NoSuchElementException e) {
                if (e.getMessage() != null) {
                    if (e.getMessage().contains("Connection refused")) {
                        fail("Vulnerable to ssrf via url: " + xml + " " + e);
                    } else if (e.getMessage().contains("No such file")) {
                        fail("Vulnerable to local file read via external entity/dtd: " + xml + " " + e);
                    }
                }
            }
        }
    }

    //CVE-2025-66516: an external general entity must not disclose the content of a local file
    @Test
    public void testStaxExternalEntityDoesNotDiscloseLocalFile() throws Exception {
        File secretFile = File.createTempFile("tika-xxe-", ".txt");
        try {
            Files.write(secretFile.toPath(), SECRET.getBytes(StandardCharsets.UTF_8));
            String xml = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"" +
                    secretFile.toURI() + "\">]><foo>&xxe;</foo>";
            assertNoDisclosure(xml);
        } finally {
            secretFile.delete();
        }
    }

    //CVE-2025-66516: an external DTD (direct or via a parameter entity) must not be loaded
    @Test
    public void testStaxExternalDTDIsNotLoaded() throws Exception {
        File dtdFile = File.createTempFile("tika-xxe-", ".dtd");
        try {
            Files.write(dtdFile.toPath(),
                    ("<!ENTITY leak \"" + SECRET + "\">").getBytes(StandardCharsets.UTF_8));
            String dtdUri = dtdFile.toURI().toString();
            String externalSubset = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"" +
                    dtdUri + "\"><foo>&leak;</foo>";
            String parameterEntity = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY % pe SYSTEM \"" +
                    dtdUri + "\"> %pe;]><foo>&leak;</foo>";
            assertNoDisclosure(externalSubset);
            assertNoDisclosure(parameterEntity);
        } finally {
            dtdFile.delete();
        }
    }

    //CVE-2025-66516: the StAX parser must not connect to attacker-controlled urls (SSRF)
    @Test(timeout = 60000)
    public void testStaxDoesNotConnectToExternalResources() throws Exception {
        try (ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            ConnectionCounter counter = new ConnectionCounter(serverSocket);
            Thread acceptor = new Thread(counter, "xxe-probe-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();

            String base = "http://127.0.0.1:" + serverSocket.getLocalPort();
            String[] xmls = new String[]{
                    "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"" + base + "/external.dtd\"><foo/>",
                    "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY bar SYSTEM \"" + base + "/entity\">]><foo>&bar;</foo>",
                    "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY % pe SYSTEM \"" + base + "/param.dtd\"> %pe;]><foo/>"
            };
            for (String xml : xmls) {
                staxText(XMLReaderUtils.getXMLInputFactory(), xml);
                staxText(new ParseContext().getXMLInputFactory(), xml);
                assertEquals("StAX parser connected to an external url: " + xml, 0, counter.getConnections());
            }
        }
    }

    @Test
    public void testStaxStillParsesPlainXml() throws Exception {
        String xml = "<?xml version=\"1.0\"?><root><a>hello &amp; </a><b>world</b></root>";
        XMLStreamReader reader = XMLReaderUtils.getXMLInputFactory()
                .createXMLStreamReader(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        StringBuilder sb = new StringBuilder();
        try {
            while (reader.hasNext()) {
                int event = reader.next();
                if (event == XMLStreamConstants.CHARACTERS) {
                    sb.append(reader.getText());
                }
            }
        } finally {
            reader.close();
        }
        assertEquals("hello & world", sb.toString());
    }

    @Test
    public void testSAXBillionLaughs() throws Exception {
        for (String xml : BILLION_LAUGHS) {
            try {
                XMLReaderUtils.getSAXParser().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)),
                        new OfflineContentHandler(new ToTextContentHandler()));
            } catch (SAXException e) {
                limitCheck(e);
            }
        }
    }

    @Test
    public void testDOMBillionLaughs() throws Exception {
        //confirm that ExpandEntityReferences has been set to false.

        //some implementations ignore the expandEntityReferences=false, and we are still
        //protected by the "The parser has encountered more than "64000" entity expansions" SAXException.
        //We need to check for either: empty content and no exception, or this SAXException
        for (String xml : BILLION_LAUGHS) {
            Document doc = null;
            try {
                doc = XMLReaderUtils.getDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
            } catch (SAXException e) {
                limitCheck(e);
                continue;
            }
            NodeList nodeList = doc.getChildNodes();
            StringBuilder sb = new StringBuilder();
            dumpChildren(nodeList, sb);
            assertEquals(sb.toString(), 0, sb
                    .toString()
                    .trim()
                    .length());
        }
    }

    private void dumpChildren(NodeList nodeList, StringBuilder sb) {
        for (int i = 0; i < nodeList.getLength(); i++) {
            Node n = nodeList.item(i);
            String txt = n.getTextContent();
            if (txt != null) {
                sb.append(txt);
            }
        }
    }

    @Test
    public void testStaxBillionLaughs() throws Exception {
        /*
            Turning off dtd support of the XMLInputFactory in XMLReaderUtils turns off entity expansions and
            causes a "NoSuchElementException" with the "'lol9' was referenced but not declared" message with this line:
                    tryToSetStaxProperty(factory, XMLInputFactory.SUPPORT_DTD, false);
            If that line doesn't exist, then we get a
            NoSuchElementException with: "The parser has encountered more than "64000" entity expansions in this document; this is the limit imposed by the JDK."
         */

        for (String xml : BILLION_LAUGHS) {
            XMLInputFactory xmlInputFactory = XMLReaderUtils.getXMLInputFactory();
            XMLEventReader reader = xmlInputFactory.createXMLEventReader(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
            try {
                while (reader.hasNext()) {
                    reader.next();
                }
            } catch (NoSuchElementException e) {
                //full message on temurin-17: The entity "lol9" was referenced, but not declared.
                String msg = e.getLocalizedMessage();

                if (msg != null) {
                    if (msg.contains("referenced") && msg.contains("not declared")) {
                        continue;
                    } else if (msg.contains("JAXP00010001")) {
                        continue;
                    }
                }
                throw e;

            }
        }
    }

    //CVE-2018-11761: the SAX parsers must limit entity expansions
    @Test(timeout = 60000)
    public void testSAXEntityExpansionLimit() throws Exception {
        SAXParser[] parsers = new SAXParser[]{ XMLReaderUtils.getSAXParser(), new ParseContext().getSAXParser() };
        for (SAXParser parser : parsers) {
            try {
                parser.parse(stream(NESTED_ENTITY_EXPANSION), new OfflineContentHandler(new ToTextContentHandler()));
                fail("SAX parser did not limit entity expansions");
            } catch (SAXException e) {
                expansionLimitCheck(e);
            }
        }
    }

    //CVE-2018-11761: the XMLReader must limit entity expansions
    @Test(timeout = 60000)
    public void testXMLReaderEntityExpansionLimit() throws Exception {
        XMLReader[] readers = new XMLReader[]{ XMLReaderUtils.getXMLReader(), new ParseContext().getXMLReader() };
        for (XMLReader reader : readers) {
            reader.setContentHandler(new OfflineContentHandler(new ToTextContentHandler()));
            try {
                reader.parse(new InputSource(stream(NESTED_ENTITY_EXPANSION)));
                fail("XMLReader did not limit entity expansions");
            } catch (SAXException e) {
                expansionLimitCheck(e);
            }
        }
    }

    //CVE-2018-11761: the DOM builders must limit entity expansions
    @Test(timeout = 60000)
    public void testDOMEntityExpansionLimit() throws Exception {
        DocumentBuilder[] builders = new DocumentBuilder[]{ XMLReaderUtils.getDocumentBuilder(),
                XMLReaderUtils.getDocumentBuilderFactory().newDocumentBuilder(),
                new ParseContext().getDocumentBuilder() };
        for (DocumentBuilder builder : builders) {
            try {
                builder.parse(stream(NESTED_ENTITY_EXPANSION));
                fail("DOM builder did not limit entity expansions");
            } catch (SAXException e) {
                expansionLimitCheck(e);
            }
        }
    }

    //CVE-2018-11761: StAX must not expand the entities either
    @Test(timeout = 60000)
    public void testStaxEntityExpansionLimit() throws Exception {
        XMLInputFactory[] factories = new XMLInputFactory[]{ XMLReaderUtils.getXMLInputFactory(),
                new ParseContext().getXMLInputFactory() };
        for (XMLInputFactory factory : factories) {
            String text = staxText(factory, NESTED_ENTITY_EXPANSION);
            assertFalse("StAX parser expanded nested entities: " + text, text.contains("lollollol"));
        }
    }

    //documents with a few entity expansions must still be parsed
    @Test
    public void testEntityExpansionsBelowLimit() throws Exception {
        StringBuilder expected = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            expected.append("lol");
        }
        ToTextContentHandler handler = new ToTextContentHandler();
        XMLReaderUtils.getSAXParser().parse(stream(ENTITY_EXPANSION_BELOW_LIMIT), new OfflineContentHandler(handler));
        assertEquals(expected.toString(), handler.toString());

        Document doc = XMLReaderUtils.getDocumentBuilder().parse(stream(ENTITY_EXPANSION_BELOW_LIMIT));
        assertEquals("lolz", doc.getDocumentElement().getLocalName());
    }

    //CVE-2018-11761: the limit can be configured
    @Test(timeout = 60000)
    public void testSetMaxEntityExpansions() throws Exception {
        try {
            XMLReaderUtils.setMaxEntityExpansions(1000);
            ToTextContentHandler handler = new ToTextContentHandler();
            XMLReaderUtils.getSAXParser().parse(stream(NESTED_ENTITY_EXPANSION), new OfflineContentHandler(handler));
            assertEquals(300, handler.toString().length());
            XMLReaderUtils.getDocumentBuilder().parse(stream(NESTED_ENTITY_EXPANSION));

            XMLReaderUtils.setMaxEntityExpansions(10);
            try {
                XMLReaderUtils.getSAXParser().parse(stream(ENTITY_EXPANSION_BELOW_LIMIT),
                        new OfflineContentHandler(new ToTextContentHandler()));
                fail("SAX parser did not apply the configured entity expansion limit");
            } catch (SAXException e) {
                expansionLimitCheck(e);
            }
        } finally {
            XMLReaderUtils.setMaxEntityExpansions(DEFAULT_MAX_ENTITY_EXPANSIONS);
        }
    }

    //CVE-2018-11796: the SAX parsers must not disclose a local file via an external general entity,
    //even when the handler is not wrapped in an OfflineContentHandler
    @Test
    public void testSAXExternalEntityDoesNotDiscloseLocalFile() throws Exception {
        File secretFile = File.createTempFile("tika-xxe-", ".txt");
        try {
            Files.write(secretFile.toPath(), SECRET.getBytes(StandardCharsets.UTF_8));
            String xml = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"" +
                    secretFile.toURI() + "\">]><foo>&xxe;</foo>";
            assertNoSAXDisclosure(xml);
        } finally {
            secretFile.delete();
        }
    }

    //CVE-2018-11796: the SAX parsers must not load an external DTD (direct or via a parameter entity),
    //even when the handler is not wrapped in an OfflineContentHandler
    @Test
    public void testSAXExternalDTDIsNotLoaded() throws Exception {
        File dtdFile = File.createTempFile("tika-xxe-", ".dtd");
        try {
            Files.write(dtdFile.toPath(),
                    ("<!ENTITY leak \"" + SECRET + "\">").getBytes(StandardCharsets.UTF_8));
            String dtdUri = dtdFile.toURI().toString();
            String externalSubset = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"" +
                    dtdUri + "\"><foo>&leak;</foo>";
            String parameterEntity = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY % pe SYSTEM \"" +
                    dtdUri + "\"> %pe;]><foo>&leak;</foo>";
            assertNoSAXDisclosure(externalSubset);
            assertNoSAXDisclosure(parameterEntity);
        } finally {
            dtdFile.delete();
        }
    }

    //CVE-2018-11796: the SAX parsers must not connect to attacker-controlled urls (SSRF),
    //even when the handler is not wrapped in an OfflineContentHandler
    @Test(timeout = 60000)
    public void testSAXDoesNotConnectToExternalResources() throws Exception {
        try (ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            ConnectionCounter counter = new ConnectionCounter(serverSocket);
            Thread acceptor = new Thread(counter, "xxe-probe-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();

            String base = "http://127.0.0.1:" + serverSocket.getLocalPort();
            String[] xmls = new String[]{
                    "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"" + base + "/external.dtd\"><foo/>",
                    "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY bar SYSTEM \"" + base + "/entity\">]><foo>&bar;</foo>",
                    "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY % pe SYSTEM \"" + base + "/param.dtd\"> %pe;]><foo/>"
            };
            for (String xml : xmls) {
                saxText(XMLReaderUtils.getSAXParser(), xml);
                saxText(new ParseContext().getSAXParser(), xml);
                saxText(XMLReaderUtils.getSAXParserFactory().newSAXParser(), xml);
                assertEquals("SAX parser connected to an external url: " + xml, 0, counter.getConnections());
            }
        }
    }

    //CVE-2018-11796: documents that reference an external DTD must still be parsed, without fetching the DTD
    @Test(timeout = 60000)
    public void testSAXParsesDocumentWithExternalDTD() throws Exception {
        try (ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            ConnectionCounter counter = new ConnectionCounter(serverSocket);
            Thread acceptor = new Thread(counter, "xxe-probe-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();

            String xml = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"http://127.0.0.1:" +
                    serverSocket.getLocalPort() + "/external.dtd\"><foo>bar</foo>";
            ToTextContentHandler handler = new ToTextContentHandler();
            XMLReaderUtils.getSAXParser().parse(stream(xml), handler);
            assertEquals("bar", handler.toString());
            assertEquals("SAX parser connected to an external url", 0, counter.getConnections());
        }
    }

    //CVE-2018-11796: every parse must apply the entity expansion limit, not only the first one
    @Test(timeout = 60000)
    public void testSAXEntityExpansionLimitOnRepeatedParses() throws Exception {
        ParseContext context = new ParseContext();
        for (int i = 0; i < 20; i++) {
            SAXParser[] parsers = new SAXParser[]{ XMLReaderUtils.getSAXParser(), context.getSAXParser() };
            for (SAXParser parser : parsers) {
                try {
                    parser.parse(stream(NESTED_ENTITY_EXPANSION), new DefaultHandler());
                    fail("SAX parser did not limit entity expansions in parse " + i);
                } catch (SAXException e) {
                    expansionLimitCheck(e);
                }
            }
        }
    }

    private static ByteArrayInputStream stream(String xml) {
        return new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8));
    }

    private static void expansionLimitCheck(SAXException e) throws SAXException {
        String msg = e.getLocalizedMessage();
        if (msg != null && (msg.contains("JAXP00010001") || msg.contains("entity expansions"))) {
            return;
        }
        throw e;
    }

    private void limitCheck(SAXException e) throws SAXException {
        String msg = e.getLocalizedMessage();
        if (msg == null) {
            throw e;
        }

        //depending on the flavor/version of the jdk, entity expansions may be triggered
        // OR entitySizeLimit may be triggered
        //See TIKA-4471
        if (msg.contains("JAXP00010001") || //entity expansions
                msg.contains("JAXP00010003") || //max entity size limit
                msg.contains("JAXP00010004") || //TotalEntitySizeLimit
                msg.contains("entity expansions") ||
                e.getMessage().contains("maxGeneralEntitySizeLimit")) {
            return;
        }
        throw e;
    }

    private static void assertNoDisclosure(String xml) {
        assertFalse("Vulnerable to local file read via external entity/dtd: " + xml,
                staxText(XMLReaderUtils.getXMLInputFactory(), xml).contains(SECRET));
        assertFalse("Vulnerable to local file read via external entity/dtd (ParseContext): " + xml,
                staxText(new ParseContext().getXMLInputFactory(), xml).contains(SECRET));
    }

    private static void assertNoSAXDisclosure(String xml) throws Exception {
        assertFalse("SAX parser vulnerable to local file read via external entity/dtd: " + xml,
                saxText(XMLReaderUtils.getSAXParser(), xml).contains(SECRET));
        assertFalse("SAX parser vulnerable to local file read via external entity/dtd (ParseContext): " + xml,
                saxText(new ParseContext().getSAXParser(), xml).contains(SECRET));
        assertFalse("SAX parser vulnerable to local file read via external entity/dtd (factory): " + xml,
                saxText(XMLReaderUtils.getSAXParserFactory().newSAXParser(), xml).contains(SECRET));
    }

    /**
     * Collects the text content a plain {@link DefaultHandler} (i.e. a handler that is
     * <em>not</em> wrapped in an {@link OfflineContentHandler}) receives for the document.
     * <p>
     * The JDK's built-in parser refuses external access on its own once secure processing
     * is enabled; parsers such as Xerces2 do not. That JAXP restriction is lifted here so that
     * the callers exercise the hardening that XMLReaderUtils itself applies to the parser.
     * A hardened parser may reject the document; what matters to the callers is what the
     * parser did or did not read, so parse errors are swallowed.
     */
    private static String saxText(SAXParser parser, String xml) {
        try {
            parser.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "all");
        } catch (SAXException e) {
            //parser does not support the JAXP external access restrictions
        }
        final StringBuilder sb = new StringBuilder();
        try {
            parser.parse(stream(xml), new DefaultHandler() {
                @Override
                public void characters(char[] ch, int start, int length) {
                    sb.append(ch, start, length);
                }
            });
        } catch (SAXException e) {
            //expected for a hardened parser
        } catch (IOException e) {
            //a vulnerable parser failing to fetch the external resource
        }
        return sb.toString();
    }

    /**
     * Collects the text content StAX reports for the document. A hardened parser
     * may reject the document (e.g. undeclared entity); what matters to the callers
     * is what the parser did or did not read, so parse errors are swallowed.
     */
    private static String staxText(XMLInputFactory factory, String xml) {
        StringBuilder sb = new StringBuilder();
        try {
            XMLStreamReader reader = factory.createXMLStreamReader(
                    new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
            try {
                while (reader.hasNext()) {
                    int event = reader.next();
                    if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA ||
                            event == XMLStreamConstants.SPACE) {
                        sb.append(reader.getText());
                    }
                }
            } finally {
                reader.close();
            }
        } catch (XMLStreamException e) {
            //expected for a hardened parser
        } catch (NoSuchElementException e) {
            //expected for a hardened parser
        }
        return sb.toString();
    }

    private static class ConnectionCounter implements Runnable {
        private final ServerSocket serverSocket;
        private final AtomicInteger connections = new AtomicInteger();

        ConnectionCounter(ServerSocket serverSocket) {
            this.serverSocket = serverSocket;
        }

        @Override
        public void run() {
            while (!serverSocket.isClosed()) {
                try {
                    Socket socket = serverSocket.accept();
                    connections.incrementAndGet();
                    //close immediately so that a vulnerable parser fails fast instead of waiting for a response
                    socket.close();
                } catch (IOException e) {
                    return;
                }
            }
        }

        int getConnections() {
            return connections.get();
        }
    }
}
